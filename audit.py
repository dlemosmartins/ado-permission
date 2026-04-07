"""
Lógica de comparação das ACLs de cada projeto contra o baseline.
"""

import logging
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from ado_client import AdoClient
from baseline import TARGET_GROUPS, AUDIT_ONLY_GROUPS, BUILD_SERVICE_DISPLAY_NAME, match_builtin_groups, match_build_service_group
from models import DetailRow, SummaryRow
from security_utils import resolve_ace

logger = logging.getLogger(__name__)


def _resolve_ace(acl: Optional[Dict], descriptor: str) -> Tuple[str, int, int]:
    return resolve_ace(acl, descriptor)


def _decide_action(
    baseline_mode: str,
    baseline_allow: int,
    baseline_deny: int,
    actual_mode: str,
    actual_allow: int,
    actual_deny: int,
    group_name: str,
) -> Tuple[bool, str]:
    """
    Retorna (is_drift, remediation_action).
    """
    if group_name in AUDIT_ONLY_GROUPS:
        is_drift = (
            baseline_mode != actual_mode
            or baseline_allow != actual_allow
            or baseline_deny != actual_deny
        )
        return is_drift, "AUDIT_ONLY"

    if baseline_mode == "inherit":
        if actual_mode == "explicit":
            return True, "REMOVE_EXPLICIT_ACE"
        return False, "NONE"

    # baseline_mode == "explicit"
    if (
        actual_mode == "explicit"
        and actual_allow == baseline_allow
        and actual_deny == baseline_deny
    ):
        return False, "NONE"

    return True, "SET_EXPLICIT_ACE"


def compare_group_against_baseline(
    client: AdoClient,
    project: Dict,
    group: Optional[Dict],
    group_name: str,
    baseline: Dict,
) -> Tuple[SummaryRow, List[DetailRow]]:
    """
    Compara as ACLs do grupo no projeto com o baseline.
    Retorna (SummaryRow, [DetailRow]).
    """
    project_name = project["name"]
    project_id = project["id"]

    if not group:
        summary = SummaryRow(
            project_name=project_name,
            project_id=project_id,
            group_name=group_name,
            group_found=False,
            is_drift=False,
            status="GROUP_NOT_FOUND",
            planned_action="NONE",
        )
        return summary, []

    descriptor = group["descriptor"]
    baseline_entries = baseline.get("groups", {}).get(group_name, {}).get("entries", [])

    detail_rows: List[DetailRow] = []
    any_drift = False
    any_error = False
    planned_action_summary = "NONE"

    for entry in baseline_entries:
        ns_id = entry["namespace_id"]
        ns_name = entry["namespace_name"]
        token_template = entry["token_template"]
        baseline_mode = entry["mode"]
        baseline_allow = entry["allow"]
        baseline_deny = entry["deny"]

        token = token_template.format(project_id=project_id)

        try:
            acl = client.query_acl(ns_id, token, descriptor)
            actual_mode, actual_allow, actual_deny = _resolve_ace(acl, descriptor)
            error = None
        except Exception as exc:
            logger.error(
                "Erro ACL projeto=%s grupo=%s ns=%s: %s",
                project_name, group_name, ns_name, exc,
            )
            actual_mode, actual_allow, actual_deny = "not_found", 0, 0
            error = str(exc)
            any_error = True

        is_drift, action = _decide_action(
            baseline_mode, baseline_allow, baseline_deny,
            actual_mode, actual_allow, actual_deny,
            group_name,
        )

        if is_drift:
            any_drift = True
        if action not in ("NONE", "AUDIT_ONLY") and planned_action_summary == "NONE":
            planned_action_summary = action

        detail_rows.append(
            DetailRow(
                project_name=project_name,
                project_id=project_id,
                group_name=group_name,
                namespace_name=ns_name,
                namespace_id=ns_id,
                token=token,
                baseline_mode=baseline_mode,
                baseline_allow=baseline_allow,
                baseline_deny=baseline_deny,
                actual_mode=actual_mode,
                actual_allow=actual_allow,
                actual_deny=actual_deny,
                is_drift=is_drift,
                remediation_action=action,
                error=error,
            )
        )

    if any_error:
        status = "ERROR"
    elif any_drift:
        status = "DRIFT"
    else:
        status = "OK"

    if group_name in AUDIT_ONLY_GROUPS:
        planned_action_summary = "AUDIT_ONLY"

    summary = SummaryRow(
        project_name=project_name,
        project_id=project_id,
        group_name=group_name,
        group_found=True,
        is_drift=any_drift,
        status=status,
        planned_action=planned_action_summary,
    )

    return summary, detail_rows


def _compare_build_service_against_baseline(
    client: AdoClient,
    project: Dict,
    build_service_group: Optional[Dict],
    baseline: Dict,
) -> Tuple[Optional[SummaryRow], List[DetailRow]]:
    """
    Compara as permissões do Build Service no projeto com o baseline.
    Retorna (SummaryRow|None, [DetailRow]).
    """
    bs_baseline = baseline.get("build_service")
    if not bs_baseline:
        return None, []

    group_name = bs_baseline.get("displayName", BUILD_SERVICE_DISPLAY_NAME)

    if not build_service_group:
        return SummaryRow(
            project_name=project["name"],
            project_id=project["id"],
            group_name=group_name,
            group_found=False,
            is_drift=False,
            status="GROUP_NOT_FOUND",
            planned_action="NONE",
        ), []

    # Monta um baseline "groups" temporário compatível com compare_group_against_baseline
    fake_baseline = {"groups": {group_name: {"entries": bs_baseline["entries"]}}}
    return compare_group_against_baseline(
        client, project, build_service_group, group_name, fake_baseline
    )


# ─────────────────────────────────────────────────────────────────────────────
# Worker e execução paralela
# ─────────────────────────────────────────────────────────────────────────────

def _audit_one_project(
    org: str,
    pat: str,
    project: Dict,
    target_groups: List[str],
    baseline: Dict,
) -> Tuple[List[SummaryRow], List[DetailRow]]:
    """
    Worker por projeto: cria seu próprio AdoClient (thread-safe).
    Processa os grupos padrão e o Build Service.
    """
    client = AdoClient(org, pat)
    project_name = project["name"]
    project_id = project["id"]
    summary_rows: List[SummaryRow] = []
    detail_rows: List[DetailRow] = []

    try:
        scope_descriptor = client.get_project_scope_descriptor(project_id)
        groups = client.list_project_groups(scope_descriptor)
        builtin = match_builtin_groups(groups)
        build_service_group = match_build_service_group(groups)
    except Exception as exc:
        logger.error("Erro ao processar projeto %s: %s", project_name, exc)
        for group_name in target_groups:
            summary_rows.append(
                SummaryRow(
                    project_name=project_name,
                    project_id=project_id,
                    group_name=group_name,
                    group_found=False,
                    is_drift=False,
                    status="ERROR",
                    planned_action="NONE",
                )
            )
        return summary_rows, detail_rows

    for group_name in target_groups:
        group = builtin.get(group_name)
        summary, details = compare_group_against_baseline(
            client, project, group, group_name, baseline
        )
        summary_rows.append(summary)
        detail_rows.extend(details)

    # Build Service
    bs_summary, bs_details = _compare_build_service_against_baseline(
        client, project, build_service_group, baseline
    )
    if bs_summary is not None:
        summary_rows.append(bs_summary)
        detail_rows.extend(bs_details)

    return summary_rows, detail_rows


def run_audit(
    org: str,
    pat: str,
    baseline: Dict,
    include_projects: Optional[List[str]] = None,
    exclude_projects: Optional[List[str]] = None,
    groups_filter: Optional[List[str]] = None,
    max_projects: Optional[int] = None,
    workers: Optional[int] = None,
) -> Tuple[List[SummaryRow], List[DetailRow]]:
    """
    Varre todos os projetos em paralelo e compara com o baseline.
    Retorna (summary_rows, detail_rows).
    """
    n_workers = workers or max(1, (os.cpu_count() or 2) - 1)
    target_groups = groups_filter if groups_filter else TARGET_GROUPS

    logger.info("Listando projetos da organização...")
    lister = AdoClient(org, pat)
    all_projects = lister.list_projects_raw()
    logger.info("Total de projetos encontrados: %d", len(all_projects))

    projects = _filter_projects(all_projects, include_projects, exclude_projects, max_projects)
    logger.info("Projetos a processar: %d (workers=%d)", len(projects), n_workers)

    summary_rows: List[SummaryRow] = []
    detail_rows: List[DetailRow] = []

    with ThreadPoolExecutor(max_workers=n_workers) as executor:
        futures = [
            executor.submit(_audit_one_project, org, pat, project, target_groups, baseline)
            for project in projects
        ]

    # Coleta em ordem de submissão (determinístico no Excel)
    for i, future in enumerate(futures, 1):
        project_name = projects[i - 1]["name"]
        logger.info("[%d/%d] Concluído: %s", i, len(projects), project_name)
        try:
            s_rows, d_rows = future.result()
        except Exception as exc:
            logger.error("Falha no worker para %s: %s", project_name, exc)
            s_rows, d_rows = [], []
        summary_rows.extend(s_rows)
        detail_rows.extend(d_rows)

    return summary_rows, detail_rows


def _filter_projects(
    projects: List[Dict],
    include: Optional[List[str]],
    exclude: Optional[List[str]],
    max_projects: Optional[int],
) -> List[Dict]:
    if include:
        include_lower = {p.lower() for p in include}
        projects = [p for p in projects if p["name"].lower() in include_lower]

    if exclude:
        exclude_lower = {p.lower() for p in exclude}
        projects = [p for p in projects if p["name"].lower() not in exclude_lower]

    if max_projects:
        projects = projects[:max_projects]

    return projects
