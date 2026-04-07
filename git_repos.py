"""
Auditoria e remediação de permissões de repositórios Git no Azure DevOps.

Cobre três operações por projeto:
  1. Aplica baseline ACL no token all-repositories (repoV2/{project_id})
  2. Aplica baseline ACL em cada repositório individual (repoV2/{project_id}/{repo_id})
  3. Remove ACEs de usuários diretos de cada repositório, preservando:
       - Grupos (descriptor cujo SID começa com S-1-9-1-)
       - Project Collection Build Service
       - Grupo Time padrão do projeto (displayName == "{ProjectName} Team")
"""

import logging
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from ado_client import AdoClient
from audit import _decide_action, _filter_projects
from baseline import (
    BUILD_SERVICE_DISPLAY_NAME,
    GIT_NAMESPACE_ID,
    GIT_TOKEN_ALL,
    GIT_TOKEN_REPO,
    TARGET_GROUPS,
    match_builtin_groups,
    match_build_service_group,
)
from models import DetailRow, RepoAceRow
from security_utils import resolve_ace

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Helpers para identificação de ACEs
# ─────────────────────────────────────────────────────────────────────────────

def _is_group_sid(descriptor_key: str) -> bool:
    """
    Retorna True se o ACE key corresponde a um grupo ADO.

    Os grupos no ADO têm SIDs no formato S-1-9-1-* (sub-authority 1).
    Usuários individuais têm SIDs com sub-authority diferente (ex: S-1-9-2-* ou S-1-5-*).

    Formato da chave na ACL: "Microsoft.TeamFoundation.Identity;S-1-9-..."
    NOTA: Esta heurística deve ser validada empiricamente contra a organização alvo.
    """
    sid_part = descriptor_key.split(";", 1)[-1] if ";" in descriptor_key else descriptor_key
    # SIDs de grupos ADO internos: S-1-9-1-...
    # SIDs de usuários AAD mapeados: S-1-9-2-... ou S-1-9-1551374245-... (varies)
    # Heurística mais segura: verificar via lookup de display name
    # Aqui usamos o prefixo como pré-filtro rápido
    return "S-1-9-1-" in sid_part


def _is_build_service(display_name: str) -> bool:
    return bool(display_name) and BUILD_SERVICE_DISPLAY_NAME in display_name


def _is_default_team(display_name: str, project_name: str) -> bool:
    return bool(display_name) and display_name == f"{project_name} Team"


# ─────────────────────────────────────────────────────────────────────────────
# Aplicação do baseline ACL em um token
# ─────────────────────────────────────────────────────────────────────────────

def apply_git_acl(
    client: AdoClient,
    project: Dict,
    git_baseline: Dict,
    all_groups: Dict[str, Dict],
    build_service_group: Optional[Dict],
    token: str,
    namespace_name: str,
    dry_run: bool = False,
) -> List[DetailRow]:
    """
    Compara e (opcionalmente) corrige as ACEs do token Git informado
    para cada entrada do git_baseline["groups"].

    Reutiliza _decide_action() de audit.py.
    Retorna lista de DetailRow com os resultados.
    """
    project_name = project["name"]
    project_id = project["id"]
    detail_rows: List[DetailRow] = []

    for group_name, baseline_entry in git_baseline.get("groups", {}).items():
        baseline_mode = baseline_entry.get("mode", "inherit")
        baseline_allow = baseline_entry.get("allow", 0)
        baseline_deny = baseline_entry.get("deny", 0)

        # Localiza o grupo no projeto
        if group_name == BUILD_SERVICE_DISPLAY_NAME:
            group = build_service_group
        else:
            group = all_groups.get(group_name)

        if not group:
            detail_rows.append(DetailRow(
                project_name=project_name,
                project_id=project_id,
                group_name=group_name,
                namespace_name=namespace_name,
                namespace_id=GIT_NAMESPACE_ID,
                token=token,
                baseline_mode=baseline_mode,
                baseline_allow=baseline_allow,
                baseline_deny=baseline_deny,
                actual_mode="not_found",
                actual_allow=0,
                actual_deny=0,
                is_drift=False,
                remediation_action="NONE",
                error="Group not found in project",
            ))
            continue

        descriptor = group["descriptor"]
        try:
            acl = client.query_acl(GIT_NAMESPACE_ID, token, descriptor)
            actual_mode, actual_allow, actual_deny = resolve_ace(acl, descriptor)
            error = None
        except Exception as exc:
            logger.error(
                "Erro ACL git projeto=%s grupo=%s token=%s: %s",
                project_name, group_name, token, exc,
            )
            actual_mode, actual_allow, actual_deny = "not_found", 0, 0
            error = str(exc)

        is_drift, action = _decide_action(
            baseline_mode, baseline_allow, baseline_deny,
            actual_mode, actual_allow, actual_deny,
            group_name,
        )

        if is_drift and not error:
            if action == "REMOVE_EXPLICIT_ACE":
                if dry_run:
                    logger.info("[DRY-RUN] GIT REMOVE_ACE projeto=%s grupo=%s token=%s",
                                project_name, group_name, token)
                else:
                    logger.info("GIT REMOVE_ACE projeto=%s grupo=%s token=%s",
                                project_name, group_name, token)
                    try:
                        client.remove_ace(GIT_NAMESPACE_ID, token, descriptor)
                    except Exception as exc:
                        error = str(exc)
                        logger.error("Erro REMOVE_ACE git: %s", exc)

            elif action == "SET_EXPLICIT_ACE":
                if dry_run:
                    logger.info(
                        "[DRY-RUN] GIT SET_ACE projeto=%s grupo=%s token=%s allow=%s deny=%s",
                        project_name, group_name, token, baseline_allow, baseline_deny,
                    )
                else:
                    logger.info(
                        "GIT SET_ACE projeto=%s grupo=%s token=%s allow=%s deny=%s",
                        project_name, group_name, token, baseline_allow, baseline_deny,
                    )
                    try:
                        client.set_ace(GIT_NAMESPACE_ID, token, descriptor, baseline_allow, baseline_deny)
                    except Exception as exc:
                        error = str(exc)
                        logger.error("Erro SET_ACE git: %s", exc)

        applied = is_drift and not dry_run and not error and action not in ("NONE", "AUDIT_ONLY")

        detail_rows.append(DetailRow(
            project_name=project_name,
            project_id=project_id,
            group_name=group_name,
            namespace_name=namespace_name,
            namespace_id=GIT_NAMESPACE_ID,
            token=token,
            baseline_mode=baseline_mode,
            baseline_allow=baseline_allow,
            baseline_deny=baseline_deny,
            actual_mode=actual_mode,
            actual_allow=actual_allow,
            actual_deny=actual_deny,
            is_drift=is_drift,
            remediation_action=action,
            applied=applied,
            error=error,
        ))

    return detail_rows


# ─────────────────────────────────────────────────────────────────────────────
# Remoção de usuários diretos de repositórios
# ─────────────────────────────────────────────────────────────────────────────

def remove_direct_user_aces(
    client: AdoClient,
    project: Dict,
    repo: Dict,
    identity_cache: Dict[str, str],
    dry_run: bool = False,
) -> List[RepoAceRow]:
    """
    Varre o ACL do repositório e remove ACEs de usuários diretos.
    Preserva:
      - Grupos (SID heurística S-1-9-1-*)
      - Project Collection Build Service (por displayName)
      - Grupo Time padrão do projeto ("{ProjectName} Team")

    identity_cache: dict mutável compartilhado entre repositórios do mesmo projeto
                    para evitar lookups redundantes à API de identidades.
    """
    project_name = project["name"]
    project_id = project["id"]
    repo_id = repo["id"]
    repo_name = repo["name"]
    token = GIT_TOKEN_REPO.format(project_id=project_id, repo_id=repo_id)

    ace_rows: List[RepoAceRow] = []

    try:
        acl = client.query_full_acl(GIT_NAMESPACE_ID, token)
    except Exception as exc:
        logger.error("Erro query_full_acl repo=%s: %s", repo_name, exc)
        return ace_rows

    if not acl:
        return ace_rows

    aces = acl.get("acesDictionary", {})

    for descriptor_key in list(aces.keys()):
        is_group = _is_group_sid(descriptor_key)

        # Resolve display name (usa cache para evitar chamadas repetidas)
        if descriptor_key not in identity_cache:
            identity_cache[descriptor_key] = client.lookup_identity_display_name(descriptor_key)
        display_name = identity_cache[descriptor_key]

        is_bs = _is_build_service(display_name)
        is_team = _is_default_team(display_name, project_name)

        if is_group or is_bs or is_team:
            action = "NONE"
            applied = False
            error = None
        else:
            action = "REMOVE_DIRECT_USER_ACE"
            applied = False
            error = None

            if dry_run:
                logger.info(
                    "[DRY-RUN] GIT REMOVE_USER projeto=%s repo=%s user=%s",
                    project_name, repo_name, display_name or descriptor_key,
                )
            else:
                logger.info(
                    "GIT REMOVE_USER projeto=%s repo=%s user=%s",
                    project_name, repo_name, display_name or descriptor_key,
                )
                try:
                    client.remove_ace(GIT_NAMESPACE_ID, token, descriptor_key)
                    applied = True
                except Exception as exc:
                    error = str(exc)
                    logger.error(
                        "Erro REMOVE_USER git repo=%s user=%s: %s",
                        repo_name, descriptor_key, exc,
                    )

            if not dry_run and not error:
                applied = True

        ace_rows.append(RepoAceRow(
            project_name=project_name,
            project_id=project_id,
            repo_id=repo_id,
            repo_name=repo_name,
            token=token,
            descriptor_key=descriptor_key,
            display_name=display_name,
            is_group=is_group,
            is_build_service=is_bs,
            is_default_team=is_team,
            remediation_action=action,
            applied=applied,
            error=error,
        ))

    return ace_rows


# ─────────────────────────────────────────────────────────────────────────────
# Worker e execução paralela
# ─────────────────────────────────────────────────────────────────────────────

def _process_git_project(
    org: str,
    pat: str,
    project: Dict,
    git_baseline: Dict,
    dry_run: bool,
) -> Tuple[List[DetailRow], List[RepoAceRow]]:
    """
    Worker por projeto: cria seu próprio AdoClient.
    1. Aplica baseline no token all-repos.
    2. Lista repositórios; para cada um: aplica baseline + remove usuários diretos.
    """
    client = AdoClient(org, pat)
    project_name = project["name"]
    project_id = project["id"]
    detail_rows: List[DetailRow] = []
    ace_rows: List[RepoAceRow] = []

    try:
        scope_descriptor = client.get_project_scope_descriptor(project_id)
        groups = client.list_project_groups(scope_descriptor)
        all_groups = match_builtin_groups(groups)
        build_service_group = match_build_service_group(groups)
    except Exception as exc:
        logger.error("Erro ao obter grupos do projeto %s: %s", project_name, exc)
        return detail_rows, ace_rows

    # 1. Token all-repositories
    all_repos_token = GIT_TOKEN_ALL.format(project_id=project_id)
    detail_rows.extend(apply_git_acl(
        client, project, git_baseline, all_groups, build_service_group,
        token=all_repos_token,
        namespace_name="GitRepositories/AllRepos",
        dry_run=dry_run,
    ))

    # 2. Repositórios individuais
    try:
        repos = client.list_repositories(project_id)
    except Exception as exc:
        logger.error("Erro ao listar repos do projeto %s: %s", project_name, exc)
        return detail_rows, ace_rows

    identity_cache: Dict[str, str] = {}

    for repo in repos:
        repo_token = GIT_TOKEN_REPO.format(project_id=project_id, repo_id=repo["id"])
        detail_rows.extend(apply_git_acl(
            client, project, git_baseline, all_groups, build_service_group,
            token=repo_token,
            namespace_name=f"GitRepositories/{repo['name']}",
            dry_run=dry_run,
        ))
        ace_rows.extend(remove_direct_user_aces(
            client, project, repo, identity_cache, dry_run=dry_run
        ))

    return detail_rows, ace_rows


def _run_git(
    org: str,
    pat: str,
    git_baseline: Dict,
    include_projects: Optional[List[str]],
    exclude_projects: Optional[List[str]],
    max_projects: Optional[int],
    dry_run: bool,
    workers: Optional[int],
) -> Tuple[List[DetailRow], List[RepoAceRow]]:
    n_workers = workers or max(1, (os.cpu_count() or 2) - 1)

    lister = AdoClient(org, pat)
    all_projects = lister.list_projects_raw()
    projects = _filter_projects(all_projects, include_projects, exclude_projects, max_projects)
    logger.info(
        "Git repos — projetos a processar: %d (workers=%d, dry_run=%s)",
        len(projects), n_workers, dry_run,
    )

    detail_rows: List[DetailRow] = []
    ace_rows: List[RepoAceRow] = []

    with ThreadPoolExecutor(max_workers=n_workers) as executor:
        futures = [
            executor.submit(_process_git_project, org, pat, project, git_baseline, dry_run)
            for project in projects
        ]

    for i, future in enumerate(futures, 1):
        project_name = projects[i - 1]["name"]
        logger.info("[%d/%d] Git concluído: %s", i, len(projects), project_name)
        try:
            d_rows, a_rows = future.result()
        except Exception as exc:
            logger.error("Falha no worker git para %s: %s", project_name, exc)
            d_rows, a_rows = [], []
        detail_rows.extend(d_rows)
        ace_rows.extend(a_rows)

    return detail_rows, ace_rows


def run_git_audit(
    org: str,
    pat: str,
    git_baseline: Dict,
    include_projects: Optional[List[str]] = None,
    exclude_projects: Optional[List[str]] = None,
    max_projects: Optional[int] = None,
    workers: Optional[int] = None,
) -> Tuple[List[DetailRow], List[RepoAceRow]]:
    """Auditoria paralela de repositórios Git (sem aplicar alterações)."""
    return _run_git(org, pat, git_baseline, include_projects, exclude_projects,
                    max_projects, dry_run=True, workers=workers)


def run_git_remediation(
    org: str,
    pat: str,
    git_baseline: Dict,
    include_projects: Optional[List[str]] = None,
    exclude_projects: Optional[List[str]] = None,
    max_projects: Optional[int] = None,
    dry_run: bool = False,
    workers: Optional[int] = None,
) -> Tuple[List[DetailRow], List[RepoAceRow]]:
    """Remediação paralela de repositórios Git."""
    return _run_git(org, pat, git_baseline, include_projects, exclude_projects,
                    max_projects, dry_run=dry_run, workers=workers)
