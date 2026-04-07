"""
Auditoria e remediação de permissões de Pipeline Environments no Azure DevOps.

Usa o namespace ACL 'Environment' (83d4c2e6-e57d-4d6e-892b-b87222b7ad20)
com token Environments/{project_id}/{env_id} para o nível específico de cada
environment.

A comparação é feita por grupo (TARGET_GROUPS), comparando allow/deny bits
contra o baseline capturado do projeto modelo.
"""

import logging
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from ado_client import AdoClient
from audit import _decide_action
from baseline import ENV_NAMESPACE_ID, ENV_TOKEN_ENV, TARGET_GROUPS, match_builtin_groups
from models import EnvAceRow, EnvSummaryRow
from security_utils import resolve_ace

logger = logging.getLogger(__name__)


def _resolve_ace(acl: Optional[Dict], descriptor: str) -> Tuple[str, int, int]:
    return resolve_ace(acl, descriptor)


def compare_env_against_baseline(
    client: AdoClient,
    project: Dict,
    env: Dict,
    env_baseline: Dict,
    builtin_groups: Dict[str, Dict],
) -> Tuple[EnvSummaryRow, List[EnvAceRow]]:
    """
    Compara as ACEs do nível de environment específico contra o baseline.
    Retorna (EnvSummaryRow, [EnvAceRow]).
    """
    project_name = project["name"]
    project_id = project["id"]
    env_id = env["id"]
    env_name = env["name"]
    baseline_groups: Dict[str, Dict] = env_baseline.get("groups", {})

    token = ENV_TOKEN_ENV.format(project_id=project_id, env_id=env_id)

    ace_rows: List[EnvAceRow] = []
    any_drift = False
    any_error = False

    # Query ACL once for this env token (shared across all groups)
    try:
        acl = client.query_acl(ENV_NAMESPACE_ID, token, "")
    except Exception as exc:
        logger.error("Erro ao consultar ACL do env=%s: %s", env_name, exc)
        acl = None
        any_error = True

    for group_name in TARGET_GROUPS:
        group = builtin_groups.get(group_name)
        if not group:
            continue

        descriptor = group["descriptor"]
        bl = baseline_groups.get(group_name, {"mode": "inherit", "allow": 0, "deny": 0})

        try:
            actual_mode, actual_allow, actual_deny = _resolve_ace(acl, descriptor)
        except Exception as exc:
            logger.error(
                "Erro resolve ACE env=%s grupo=%s: %s", env_name, group_name, exc
            )
            actual_mode, actual_allow, actual_deny = "error", 0, 0
            any_error = True

        is_drift, action = _decide_action(
            bl["mode"], bl["allow"], bl["deny"],
            actual_mode, actual_allow, actual_deny,
            group_name,
        )

        if is_drift:
            any_drift = True

        ace_rows.append(EnvAceRow(
            project_name=project_name,
            project_id=project_id,
            env_id=env_id,
            env_name=env_name,
            group_name=group_name,
            descriptor_key=descriptor,
            baseline_mode=bl["mode"],
            baseline_allow=bl["allow"],
            baseline_deny=bl["deny"],
            actual_mode=actual_mode,
            actual_allow=actual_allow,
            actual_deny=actual_deny,
            is_drift=is_drift,
            remediation_action=action,
        ))

    status = "ERROR" if any_error else ("DRIFT" if any_drift else "OK")

    planned_action = "NONE"
    if any_drift:
        actions = {r.remediation_action for r in ace_rows if r.is_drift}
        if "REMOVE_EXPLICIT_ACE" in actions and "SET_EXPLICIT_ACE" in actions:
            planned_action = "REMOVE_EXPLICIT_ACE"
        elif "REMOVE_EXPLICIT_ACE" in actions:
            planned_action = "REMOVE_EXPLICIT_ACE"
        elif "SET_EXPLICIT_ACE" in actions:
            planned_action = "SET_EXPLICIT_ACE"

    summary = EnvSummaryRow(
        project_name=project_name,
        project_id=project_id,
        env_id=env_id,
        env_name=env_name,
        is_drift=any_drift,
        status=status,
        planned_action=planned_action,
    )

    return summary, ace_rows


def apply_env_remediation(
    client: AdoClient,
    project: Dict,
    env: Dict,
    ace_rows: List[EnvAceRow],
    dry_run: bool = False,
) -> None:
    """
    Aplica REMOVE_EXPLICIT_ACE ou SET_EXPLICIT_ACE para cada EnvAceRow com is_drift=True.
    Modifica ace_rows em-place (applied / error).
    """
    project_id = project["id"]
    env_id = env["id"]
    env_name = env["name"]
    project_name = project["name"]

    token = ENV_TOKEN_ENV.format(project_id=project_id, env_id=env_id)

    for row in ace_rows:
        if not row.is_drift or row.remediation_action == "NONE":
            continue
        if row.remediation_action == "AUDIT_ONLY":
            continue

        if row.remediation_action == "REMOVE_EXPLICIT_ACE":
            if dry_run:
                logger.info(
                    "[DRY-RUN] ENV REMOVE_EXPLICIT_ACE projeto=%s env=%s grupo=%s",
                    project_name, env_name, row.group_name,
                )
            else:
                logger.info(
                    "ENV REMOVE_EXPLICIT_ACE projeto=%s env=%s grupo=%s",
                    project_name, env_name, row.group_name,
                )
                try:
                    client.remove_ace(ENV_NAMESPACE_ID, token, row.descriptor_key)
                    row.applied = True
                except Exception as exc:
                    row.error = str(exc)
                    logger.error(
                        "Erro REMOVE_EXPLICIT_ACE env=%s grupo=%s: %s",
                        env_name, row.group_name, exc,
                    )

        elif row.remediation_action == "SET_EXPLICIT_ACE":
            if dry_run:
                logger.info(
                    "[DRY-RUN] ENV SET_EXPLICIT_ACE projeto=%s env=%s grupo=%s allow=%s deny=%s",
                    project_name, env_name, row.group_name, row.baseline_allow, row.baseline_deny,
                )
            else:
                logger.info(
                    "ENV SET_EXPLICIT_ACE projeto=%s env=%s grupo=%s allow=%s deny=%s",
                    project_name, env_name, row.group_name, row.baseline_allow, row.baseline_deny,
                )
                try:
                    client.set_ace(
                        ENV_NAMESPACE_ID, token, row.descriptor_key,
                        row.baseline_allow, row.baseline_deny,
                    )
                    row.applied = True
                except Exception as exc:
                    row.error = str(exc)
                    logger.error(
                        "Erro SET_EXPLICIT_ACE env=%s grupo=%s: %s",
                        env_name, row.group_name, exc,
                    )


# ─────────────────────────────────────────────────────────────────────────────
# Worker e execução paralela
# ─────────────────────────────────────────────────────────────────────────────

def _filter_projects(
    all_projects: List[Dict],
    include_projects: Optional[List[str]],
    exclude_projects: Optional[List[str]],
    max_projects: Optional[int],
) -> List[Dict]:
    from audit import _filter_projects as _fp
    return _fp(all_projects, include_projects, exclude_projects, max_projects)


def _process_env_project(
    org: str,
    pat: str,
    project: Dict,
    env_baseline: Dict,
    dry_run: bool,
) -> Tuple[List[EnvSummaryRow], List[EnvAceRow]]:
    """
    Worker por projeto: cria seu próprio AdoClient.
    Lista todos os environments e compara/remedia cada um.
    """
    client = AdoClient(org, pat)
    project_name = project["name"]
    project_id = project["id"]
    summary_rows: List[EnvSummaryRow] = []
    ace_rows_all: List[EnvAceRow] = []

    try:
        scope_descriptor = client.get_project_scope_descriptor(project_id)
        groups = client.list_project_groups(scope_descriptor)
        builtin_groups = match_builtin_groups(groups)
    except Exception as exc:
        logger.error("Erro ao obter grupos do projeto %s: %s", project_name, exc)
        builtin_groups = {}

    try:
        environments = client.list_environments(project_id)
    except Exception as exc:
        logger.warning("Erro ao listar environments do projeto %s: %s", project_name, exc)
        return summary_rows, ace_rows_all

    if not environments:
        logger.debug("Projeto %s: nenhum environment encontrado", project_name)
        return summary_rows, ace_rows_all

    for env in environments:
        env_id = env["id"]
        env_name = env["name"]

        summary, ace_rows = compare_env_against_baseline(
            client, project, env, env_baseline, builtin_groups
        )

        if summary.is_drift and not dry_run:
            apply_env_remediation(client, project, env, ace_rows, dry_run=False)
            any_error = any(r.error for r in ace_rows)
            summary.status = "REMEDIATED" if not any_error else "ERROR"
            summary.planned_action = "APPLIED"
        elif summary.is_drift and dry_run:
            apply_env_remediation(client, project, env, ace_rows, dry_run=True)

        summary_rows.append(summary)
        ace_rows_all.extend(ace_rows)

    return summary_rows, ace_rows_all


def _run_env(
    org: str,
    pat: str,
    env_baseline: Dict,
    include_projects: Optional[List[str]],
    exclude_projects: Optional[List[str]],
    max_projects: Optional[int],
    dry_run: bool,
    workers: Optional[int],
) -> Tuple[List[EnvSummaryRow], List[EnvAceRow]]:
    n_workers = workers or max(1, (os.cpu_count() or 2) - 1)

    lister = AdoClient(org, pat)
    all_projects = lister.list_projects_raw()

    from audit import _filter_projects as _fp
    projects = _fp(all_projects, include_projects, exclude_projects, max_projects)
    logger.info(
        "Environments — projetos a processar: %d (workers=%d, dry_run=%s)",
        len(projects), n_workers, dry_run,
    )

    summary_rows: List[EnvSummaryRow] = []
    ace_rows: List[EnvAceRow] = []

    with ThreadPoolExecutor(max_workers=n_workers) as executor:
        futures = [
            executor.submit(_process_env_project, org, pat, project, env_baseline, dry_run)
            for project in projects
        ]

    for i, future in enumerate(futures, 1):
        project_name = projects[i - 1]["name"]
        logger.info("[%d/%d] Env concluído: %s", i, len(projects), project_name)
        try:
            s_rows, a_rows = future.result()
        except Exception as exc:
            logger.error("Falha no worker env para %s: %s", project_name, exc)
            s_rows, a_rows = [], []
        summary_rows.extend(s_rows)
        ace_rows.extend(a_rows)

    return summary_rows, ace_rows


def run_env_audit(
    org: str,
    pat: str,
    env_baseline: Dict,
    include_projects: Optional[List[str]] = None,
    exclude_projects: Optional[List[str]] = None,
    max_projects: Optional[int] = None,
    workers: Optional[int] = None,
) -> Tuple[List[EnvSummaryRow], List[EnvAceRow]]:
    """Auditoria paralela de environments (sem aplicar alterações)."""
    return _run_env(org, pat, env_baseline, include_projects, exclude_projects,
                    max_projects, dry_run=True, workers=workers)


def run_env_remediation(
    org: str,
    pat: str,
    env_baseline: Dict,
    include_projects: Optional[List[str]] = None,
    exclude_projects: Optional[List[str]] = None,
    max_projects: Optional[int] = None,
    dry_run: bool = False,
    workers: Optional[int] = None,
) -> Tuple[List[EnvSummaryRow], List[EnvAceRow]]:
    """Remediação paralela de environments."""
    return _run_env(org, pat, env_baseline, include_projects, exclude_projects,
                    max_projects, dry_run=dry_run, workers=workers)
