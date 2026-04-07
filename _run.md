# Como executar o script

## Pre-requisitos

- Python 3.9+
- Personal Access Token (PAT) do Azure DevOps com permissoes:
  - **Identity**: Read
  - **Project and Team**: Read
  - **Security**: Read & Write (necessario para remediacao)
  - **Graph**: Read
- Um projeto modelo com as permissoes no estado desejado (ex: `default-project`)
- Para `capture-env-baseline`: ter pelo menos um environment criado no projeto modelo

## 1. Instalar dependencias

```bash
pip install -r requirements.txt
```

---

## GRUPOS / PIPELINES (namespace ACL)

Cobre os namespaces: Project, Tagging, Build e Environment (nivel de projeto).

### 2. Capturar o baseline do projeto modelo

Le os grupos padrao e permissoes do projeto de referencia. Salva em `baseline_default_groups.json`.

```bash
python main.py capture-baseline \
  --org <sua-org> \
  --pat <seu-pat> \
  --project "<projeto-modelo>" \
  --out baseline_default_groups.json
```

### 3. Auditar todos os projetos

Varre todos os projetos da organizacao, compara com o baseline e gera o Excel de auditoria.
Nenhuma alteracao e feita.

```bash
python main.py audit-xlsx \
  --org <sua-org> \
  --pat <seu-pat> \
  --baseline baseline_default_groups.json \
  --out output/ado_audit.xlsx
```

### 4. Simular a remediacao (dry-run)

Simula o que seria corrigido sem alterar nada. Recomendado antes de rodar a remediacao real.

```bash
python main.py remediate-defaults \
  --org <sua-org> \
  --pat <seu-pat> \
  --baseline baseline_default_groups.json \
  --dry-run \
  --out output/ado_remediation_dryrun.xlsx
```

### 5. Aplicar a remediacao

Corrige todos os projetos com DRIFT. Salva o estado atual em `output/backup_antes.json` antes de alterar.

```bash
python main.py remediate-defaults \
  --org <sua-org> \
  --pat <seu-pat> \
  --baseline baseline_default_groups.json \
  --backup-json output/backup_antes.json \
  --out output/ado_remediation.xlsx
```

---

## GIT REPOSITORIES (namespace GitRepositories)

Cobre permissoes no token all-repos e por repositorio. Remove usuarios diretos (preserva grupos, Build Service e Team do projeto).

### 6. Capturar o baseline de repositorios Git

Le as permissoes do token all-repos do projeto modelo e salva em `git_baseline.json`.

```bash
python main.py capture-git-baseline \
  --org <sua-org> \
  --pat <seu-pat> \
  --project "<projeto-modelo>" \
  --out git_baseline.json
```

### 7. Auditar repositorios Git

Compara ACLs all-repos e por repositorio com o baseline. Identifica usuarios diretos.
Nenhuma alteracao e feita.

```bash
python main.py audit-git-repos \
  --org <sua-org> \
  --pat <seu-pat> \
  --git-baseline git_baseline.json \
  --out output/git_audit.xlsx
```

### 8. Simular remediacao Git (dry-run)

```bash
python main.py remediate-git-repos \
  --org <sua-org> \
  --pat <seu-pat> \
  --git-baseline git_baseline.json \
  --dry-run \
  --out output/git_remediation_dryrun.xlsx
```

### 9. Aplicar remediacao Git

Corrige ACLs divergentes e remove usuarios diretos dos repositorios.

```bash
python main.py remediate-git-repos \
  --org <sua-org> \
  --pat <seu-pat> \
  --git-baseline git_baseline.json \
  --out output/git_remediation.xlsx
```

---

## PIPELINE ENVIRONMENTS (namespace Environment)

Cobre permissoes ACL no nivel de cada environment especifico (`Environments/{project_id}/{env_id}`).
As permissoes no nivel de projeto (quem pode criar environments) ja sao cobertas pelos Grupos/Pipelines acima.

### 10. Capturar o baseline de environments

Le as ACEs do nivel de environment do projeto modelo e salva em `env_baseline.json`.

> **Como obter o `--env-id`:** No portal ADO acesse `Pipelines > Environments`, abra o environment
> desejado e o ID aparece na URL: `.../environments/<ID>/...`

```bash
python main.py capture-env-baseline \
  --org <sua-org> \
  --pat <seu-pat> \
  --project "<projeto-modelo>" \
  --env-id <id-do-environment> \
  --out env_baseline.json
```

### 11. Auditar environments

Compara as ACEs de cada environment de todos os projetos com o baseline.
Nenhuma alteracao e feita.

```bash
python main.py audit-environments \
  --org <sua-org> \
  --pat <seu-pat> \
  --env-baseline env_baseline.json \
  --out output/env_audit.xlsx
```

### 12. Simular remediacao de environments (dry-run)

```bash
python main.py remediate-environments \
  --org <sua-org> \
  --pat <seu-pat> \
  --env-baseline env_baseline.json \
  --dry-run \
  --out output/env_remediation_dryrun.xlsx
```

### 13. Aplicar remediacao de environments

Remove ACEs explicitas indevidas nos environments.

```bash
python main.py remediate-environments \
  --org <sua-org> \
  --pat <seu-pat> \
  --env-baseline env_baseline.json \
  --out output/env_remediation.xlsx
```

---

## Opcoes uteis para todos os modos

| Opcao | Descricao |
|---|---|
| `--include-project ProjA ProjB` | Processa apenas os projetos informados |
| `--exclude-project ProjC` | Ignora os projetos informados |
| `--max-projects 10` | Limita o numero de projetos (util para testes) |
| `--verbose` | Exibe log detalhado (DEBUG) |
| `--groups Readers Contributors` | (somente grupos/pipelines) Filtra grupos a auditar |
| `--backup-json output/backup.json` | (somente remediate-defaults) Salva estado anterior |

### Exemplos com filtros

Auditar apenas um projeto:

```bash
python main.py audit-xlsx \
  --org <sua-org> \
  --pat <seu-pat> \
  --baseline baseline_default_groups.json \
  --out output/ado_audit.xlsx \
  --include-project "NomeDoProjeto"
```

Auditar git repos de um unico projeto:

```bash
python main.py audit-git-repos \
  --org <sua-org> \
  --pat <seu-pat> \
  --git-baseline git_baseline.json \
  --out output/git_audit.xlsx \
  --include-project "NomeDoProjeto"
```

Auditar environments de um unico projeto:

```bash
python main.py audit-environments \
  --org <sua-org> \
  --pat <seu-pat> \
  --env-baseline env_baseline.json \
  --out output/env_audit.xlsx \
  --include-project "NomeDoProjeto"
```
