# Guia de analise dos resultados

Este documento explica o que cada comando faz, o que ele gera no Excel e como interpretar cada coluna e aba.

---

## Cores no Excel

Todas as abas usam o mesmo esquema de cores por linha:

| Cor            | Significado                                                      |
| -------------- | ---------------------------------------------------------------- |
| Verde claro    | **OK** - permissao identica ao baseline, nenhuma acao necessaria |
| Amarelo        | **DRIFT** - divergencia detectada, precisa de atencao            |
| Azul claro     | **REMEDIATED** - foi corrigido na execucao de remediacao         |
| Vermelho claro | **ERROR** - falha ao consultar ou aplicar a permissao            |
| Rosa           | **GROUP_NOT_FOUND** - grupo padrao nao existe no projeto         |

---

## GRUPOS / PIPELINES

### `capture-baseline`

Le o projeto modelo e registra o estado esperado de cada grupo padrao nos namespaces:

- **Project** - permissoes gerais do projeto
- **Tagging** - permissoes de tags
- **Build** - permissoes de pipelines (classic build)
- **Environment** - quem pode criar/gerenciar environments no projeto

Salva em `baseline_default_groups.json`. Nao gera Excel.
Deve ser reexecutado sempre que o projeto modelo for alterado intencionalmente.

---

### `audit-xlsx` - abas: `summary` e `details`

Compara todos os projetos da organizacao com o baseline. **Nenhuma alteracao e feita.**

#### Aba `summary` - uma linha por projeto × grupo

| Coluna           | O que significa                         | Como analisar                             |
| ---------------- | --------------------------------------- | ----------------------------------------- |
| `project_name`   | Nome do projeto ADO                     | -                                         |
| `project_id`     | UUID do projeto                         | -                                         |
| `group_name`     | Nome do grupo padrao (ex: Contributors) | -                                         |
| `group_found`    | O grupo existe no projeto?              | `NO` indica projeto com estrutura atipica |
| `is_drift`       | Ha divergencia em algum namespace?      | `YES` requer atencao                      |
| `status`         | Estado resumido do grupo neste projeto  | Ver tabela abaixo                         |
| `planned_action` | O que a remediacao faria                | Ver tabela abaixo                         |

**Valores de `status`:**

| Valor             | Significado                                                  |
| ----------------- | ------------------------------------------------------------ |
| `OK`              | Todas as permissoes identicas ao baseline                    |
| `DRIFT`           | Pelo menos um namespace diverge                              |
| `GROUP_NOT_FOUND` | Grupo nao existe no projeto                                  |
| `ERROR`           | Falha de API ao consultar                                    |
| `AUDIT_ONLY`      | Grupo monitorado mas nunca alterado (Project Administrators) |

**Valores de `planned_action`:**

| Valor                 | Significado                                                                  |
| --------------------- | ---------------------------------------------------------------------------- |
| `NONE`                | Nada a fazer                                                                 |
| `REMOVE_EXPLICIT_ACE` | O grupo tem ACE explicita, mas o baseline espera heranca - deve ser removida |
| `SET_EXPLICIT_ACE`    | O grupo tem bits diferentes dos esperados - deve ser corrigido               |
| `AUDIT_ONLY`          | Grupo monitorado, nao sera alterado                                          |

#### Aba `details` - uma linha por projeto × grupo × namespace

Detalha exatamente qual namespace e qual token esta divergindo.

| Coluna               | O que significa                                                                   | Como analisar                          |
| -------------------- | --------------------------------------------------------------------------------- | -------------------------------------- |
| `project_name`       | Nome do projeto                                                                   | -                                      |
| `group_name`         | Nome do grupo                                                                     | -                                      |
| `namespace_name`     | Qual namespace: Project, Tagging, Build, Environment                              | Identifica o recurso com problema      |
| `namespace_id`       | UUID do namespace de seguranca                                                    | -                                      |
| `token`              | Token de seguranca consultado                                                     | Identifica o escopo exato da permissao |
| `baseline_mode`      | `inherit` ou `explicit` - o que o modelo espera                                   | -                                      |
| `baseline_allow`     | Bits de permissao esperados (allow)                                               | Ver tabela de bits abaixo              |
| `baseline_deny`      | Bits de negacao esperados (deny)                                                  | Normalmente 0                          |
| `actual_mode`        | `inherit`, `explicit` ou `not_found` - o que existe hoje                          | Comparar com `baseline_mode`           |
| `actual_allow`       | Bits allow atuais                                                                 | Comparar com `baseline_allow`          |
| `actual_deny`        | Bits deny atuais                                                                  | Comparar com `baseline_deny`           |
| `is_drift`           | Ha divergencia nesta linha?                                                       | `YES` = acao necessaria                |
| `remediation_action` | O que sera feito: `REMOVE_EXPLICIT_ACE`, `SET_EXPLICIT_ACE`, `NONE`, `AUDIT_ONLY` | -                                      |
| `applied`            | A correcao foi aplicada? (so em remediacao)                                       | `YES` = corrigido com sucesso          |
| `error`              | Mensagem de erro, se houver                                                       | Investigar se preenchido               |

**Regra de divergencia:**

- Baseline `inherit` + actual `explicit` → `REMOVE_EXPLICIT_ACE` (ha algo configurado que nao deveria estar)
- Baseline `explicit` + actual diferente → `SET_EXPLICIT_ACE` (os bits estao errados)
- Baseline `explicit` + actual `inherit` → `SET_EXPLICIT_ACE` (permissao explicita foi removida)

---

### `remediate-defaults` - abas: `summary` e `details`

Mesmo formato do `audit-xlsx`, porem a coluna `applied` fica `YES` para cada linha corrigida com sucesso.

**Como analisar apos a remediacao:**

1. Linhas verdes com `applied=YES` → corrigidas com sucesso
2. Linhas vermelhas com `error` preenchido → falha, verificar manualmente no ADO
3. Linhas amarelas com `applied=NO` e sem erro → dry-run (nada foi alterado)
4. `AUDIT_ONLY` → Project Administrators - divergencia registrada mas nunca alterada, agir manualmente se necessario

---

## GIT REPOSITORIES

### `capture-git-baseline`

Le as permissoes do token all-repos (`repoV2/{project_id}`) do projeto modelo para cada grupo padrao.
Salva em `git_baseline.json`. Nao gera Excel.

---

### `audit-git-repos` - abas: `git_details` e `git_user_aces`

Verifica dois problemas distintos em cada repositorio:

1. **ACLs divergentes** - grupos com bits diferentes do baseline
2. **Usuarios diretos** - pessoas fisicas com permissao direta no repo (deveriam estar apenas em grupos)

#### Aba `git_details` - uma linha por repo × grupo

Mesmas colunas que `details` (veja acima). O campo `token` identifica o escopo:

| Formato do token                | Escopo                                             |
| ------------------------------- | -------------------------------------------------- |
| `repoV2/{project_id}`           | All-repositories - afeta todos os repos do projeto |
| `repoV2/{project_id}/{repo_id}` | Repositorio especifico                             |

**Como analisar:**

- Linhas com `is_drift=YES` no token all-repos afetam todos os repos de uma vez
- Linhas com `is_drift=YES` em token de repo especifico indicam configuracao manual indevida naquele repo
- `REMOVE_EXPLICIT_ACE` em repo especifico: ha uma ACE manual que sobrepoe a heranca - deve ser removida
- `SET_EXPLICIT_ACE` em all-repos: os bits do grupo estao errados na raiz do projeto

#### Aba `git_user_aces` - uma linha por ACE encontrada nos repos

Lista todas as ACEs encontradas nos repositorios, com foco em identificar usuarios diretos.

| Coluna               | O que significa                                    | Como analisar                       |
| -------------------- | -------------------------------------------------- | ----------------------------------- |
| `project_name`       | Nome do projeto                                    | -                                   |
| `repo_name`          | Nome do repositorio                                | -                                   |
| `repo_id`            | UUID do repositorio                                | -                                   |
| `token`              | Token do repo onde a ACE foi encontrada            | -                                   |
| `descriptor_key`     | Chave de seguranca completa da identidade          | -                                   |
| `display_name`       | Nome resolvido da identidade (usuario ou grupo)    | Identificar quem e                  |
| `is_group`           | A identidade e um grupo ADO?                       | `NO` = provavelmente usuario direto |
| `is_build_service`   | E o Build Service do projeto?                      | `YES` = normal, nao remover         |
| `is_default_team`    | E o grupo Team do projeto? (ex: "MeuProjeto Team") | `YES` = normal, nao remover         |
| `remediation_action` | `REMOVE_DIRECT_USER_ACE` ou `NONE`                 | `REMOVE` = usuario direto indevido  |
| `applied`            | Foi removido? (so em remediacao)                   | `YES` = removido com sucesso        |
| `error`              | Erro ao tentar remover                             | Investigar se preenchido            |

**Quem e preservado (nao removido):**

- Qualquer identidade com `is_group=YES`
- `is_build_service=YES` - necessario para pipelines funcionarem
- `is_default_team=YES` - grupo automatico do projeto

**Quem e removido:**

- Usuarios com `is_group=NO`, `is_build_service=NO`, `is_default_team=NO` - sao pessoas com acesso direto, que devem estar em grupos

---

### `remediate-git-repos` - abas: `git_details` e `git_user_aces`

Mesmo formato do audit. Apos executar, verificar:

- `git_details`: `applied=YES` nas linhas de ACL corrigidas
- `git_user_aces`: `applied=YES` nos usuarios removidos
- Linhas com `error` preenchido: falha na operacao, verificar manualmente

---

## PIPELINE ENVIRONMENTS

### `capture-env-baseline`

Le as ACEs do nivel de environment especifico (`Environments/{project_id}/{env_id}`) do projeto modelo.
No projeto modelo padrao, nenhum grupo tem ACE explicita neste nivel - todos herdam do nivel de projeto.
Salva em `env_baseline.json`. Nao gera Excel.

> **Nota:** As permissoes de _quem pode criar environments_ (nivel de projeto) ja sao cobertas
> pelo `capture-baseline` / `audit-xlsx` via namespace Environment com token `Environments/{project_id}`.
> O `capture-env-baseline` cobre o nivel de _cada environment especifico_.

---

### `audit-environments` - abas: `env_summary` e `env_details`

Verifica se algum grupo tem ACE explicita no nivel de um environment especifico.
No padrao esperado, grupos herdam permissoes do nivel de projeto - nao devem ter ACE propria por environment.

#### Aba `env_summary` - uma linha por projeto × environment

| Coluna           | O que significa                                                | Como analisar   |
| ---------------- | -------------------------------------------------------------- | --------------- |
| `project_name`   | Nome do projeto                                                | -               |
| `env_id`         | ID numerico do environment                                     | -               |
| `env_name`       | Nome do environment                                            | -               |
| `is_drift`       | Ha grupo com ACE indevida neste environment?                   | `YES` = atencao |
| `status`         | `OK`, `DRIFT` ou `ERROR`                                       | -               |
| `planned_action` | `NONE`, `REMOVE_EXPLICIT_ACE`, `SET_EXPLICIT_ACE` ou `APPLIED` | -               |

#### Aba `env_details` - uma linha por environment × grupo

| Coluna                             | O que significa                               | Como analisar                                                        |
| ---------------------------------- | --------------------------------------------- | -------------------------------------------------------------------- |
| `env_name`                         | Nome do environment                           | -                                                                    |
| `group_name`                       | Grupo padrao sendo verificado                 | -                                                                    |
| `descriptor_key`                   | Descriptor de seguranca do grupo              | -                                                                    |
| `baseline_mode`                    | Modo esperado (normalmente `inherit`)         | -                                                                    |
| `baseline_allow` / `baseline_deny` | Bits esperados (normalmente 0)                | -                                                                    |
| `actual_mode`                      | `inherit` ou `explicit`                       | `explicit` quando nao deveria = DRIFT                                |
| `actual_allow`                     | Bits atuais                                   | Ex: `17` = View+Use (papel User), `33` = View+Create (papel Creator) |
| `actual_deny`                      | Bits de negacao atuais                        | Normalmente 0                                                        |
| `is_drift`                         | Ha ACE indevida?                              | `YES` = grupo tem permissao explicita onde deveria herdar            |
| `remediation_action`               | `REMOVE_EXPLICIT_ACE`, `NONE` ou `AUDIT_ONLY` | -                                                                    |
| `applied`                          | Foi corrigido? (so em remediacao)             | -                                                                    |
| `error`                            | Erro, se houver                               | -                                                                    |

**Como interpretar `actual_allow` em environments:**

| Valor | Bits                             | Papel equivalente no portal ADO |
| ----- | -------------------------------- | ------------------------------- |
| `1`   | View                             | Reader                          |
| `17`  | View + Use                       | User                            |
| `33`  | View + Create                    | Creator                         |
| `27`  | View + Manage + Administer + Use | Administrator                   |
| `63`  | Todos os bits                    | Controle total                  |

**Nota sobre `AUDIT_ONLY`:** O grupo `Project Administrators` e monitorado mas nunca alterado automaticamente.
Se aparecer com `is_drift=YES`, a correcao deve ser feita manualmente no portal ADO.

---

### `remediate-environments` - abas: `env_summary` e `env_details`

Remove as ACEs explicitas indevidas nos environments. Apos executar:

- `env_summary` com `status=REMEDIATED` → environment corrigido
- `env_details` com `applied=YES` → ACE removida com sucesso
- Linhas com `error` preenchido → falha, corrigir manualmente

---

## Referencia de bits de permissao

Os campos `baseline_allow`, `actual_allow`, `baseline_deny`, `actual_deny` sao mascaras de bits.
Para saber quais permissoes um valor representa, decomponha em potencias de 2.

**Namespace Build (pipelines):**

| Bit    | Permissao                      |
| ------ | ------------------------------ |
| 1      | View build pipeline            |
| 2      | Edit build pipeline            |
| 4      | Delete build pipeline          |
| 8      | Queue builds                   |
| 128    | Edit build quality             |
| 256    | Manage build qualities         |
| 512    | Destroy builds                 |
| 1024   | View build definitions         |
| 2048   | Override check-in validation   |
| 4096   | Update build information       |
| 8192   | Cancel builds                  |
| 16384  | Manage build resources         |
| 32768  | Manage build permissions       |
| 65536  | Delete build records           |
| 131072 | Manage project properties      |
| 262144 | Edit project-level information |

**Namespace GitRepositories:**

| Bit   | Permissao                                     |
| ----- | --------------------------------------------- |
| 2     | Read                                          |
| 4     | Contribute                                    |
| 8     | Force push                                    |
| 16    | Create branch                                 |
| 32    | Create tag                                    |
| 64    | Manage notes                                  |
| 128   | Bypass policies when pushing                  |
| 256   | Create repository                             |
| 512   | Delete repository                             |
| 1024  | Rename repository                             |
| 2048  | Edit policies                                 |
| 4096  | Remove others' locks                          |
| 8192  | Manage permissions                            |
| 16384 | Bypass policies when completing pull requests |
| 65536 | Contribute to pull requests                   |

**Namespace Environment:**

| Bit | Permissao              |
| --- | ---------------------- |
| 1   | View                   |
| 2   | Manage                 |
| 4   | Manage history         |
| 8   | Administer permissions |
| 16  | Use                    |
| 32  | Create                 |

---

## Fluxo de analise recomendado

```
1. Rodar audit (audit-xlsx / audit-git-repos / audit-environments)
2. Abrir o Excel e ir direto para a aba de summary (summary ou env_summary)
3. Filtrar coluna is_drift = YES
4. Para cada projeto com drift:
   a. Abrir a aba de details correspondente
   b. Filtrar is_drift = YES para ver exatamente qual namespace/grupo diverge
   c. Verificar se e um desvio intencional (ex: projeto com acesso especial autorizado)
   d. Se nao intencional: incluir na remediacao
5. Rodar dry-run da remediacao e revisar o que seria alterado
6. Rodar a remediacao real
7. Reabrir o Excel gerado pela remediacao e confirmar applied=YES em todas as linhas
8. Para linhas com error: corrigir manualmente no portal ADO
```
