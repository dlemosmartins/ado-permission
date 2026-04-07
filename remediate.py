"""
Remediação das ACLs divergentes do baseline.
"""

import json
import logging
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from ado_client import AdoClient
from audit import (
    _filter_projects,
    _compare_build_service_against_baseline,
    compare_group_against_baseline,
)
from baseline import AUDIT_ONLY_GROUPS, TARGET_GROUPS, match_builtin_groups, match_build_service_group
from models import DetailRow, SummaryRow

logger = logging.getLogger(__name__)


def apply_remediation(
    client: AdoClient,
    detail: DetailRow,
    group_descriptor: str,
    dry_run: bool,
) -> None:
    """
    Aplica a correção indicada em detail.remediation_action.
    Se dry_run=True, apenas loga sem alterar.
    """
    action = detail.remediation_action

    if action == "REMOVE_EXPLICIT_ACE":
        if dry_run:
            logger.info(
                "[DRY-RUN] REMOVE_ACE projeto=%s grupo=%s ns=%s token=%s",
                detail.project_name, detail.group_name, detail.namespace_name, detail.token,
            )
        else:
            logger.info(
                "REMOVE_ACE projeto=%s grupo=%s ns=%s",
                detail.project_name, detail.group_name, detail.namespace_name,
            )
            client.remove_ace(detail.namespace_id, detail.token, group_descriptor)
        detail.applied = not dry_run

    elif action == "SET_EXPLICIT_ACE":
        if dry_run:
            logger.info(
                "[DRY-RUN] SET_ACE projeto=%s grupo=%s ns=%s allow=%s deny=%s",
                detail.project_name, detail.group_name, detail.namespace_name,
                detail.baseline_allow, detail.baseline_deny,
            )
        else:
            logger.info(
                "SET_ACE projeto=%s grupo=%s ns=%s allow=%s deny=%s",
                detail.project_name, detail.group_name, detail.namespace_name,
                detail.baseline_allow, detail.baseline_deny,
            )
            client.set_ace(
                detail.namespace_id,
                detail.token,
                group_descriptor,
                detail.baseline_allow,
                detail.baseline_deny,
            )
        detail.applied = not dry_run


# ─────────────────────────────────────────────────────────────────────────────
# Worker e execução paralela
# ─────────────────────────────────────────────────────────────────────────────

def _remediate_one_project(
    org: str,
    pat: str,
    project: Dict,
    target_groups: List[str],
    baseline: Dict,
    dry_run: bool,
    backup_data: List[Dict],
    backup_lock: threading.Lock,
) -> Tuple[List[SummaryRow], List[DetailRow]]:
    """
    Worker por projeto: cria seu próprio AdoClient (thread-safe).
    Compara e aplica remediações para grupos padrão e Build Service.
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

    # Processa grupos padrão + Build Service
    group_items = [(gn, builtin.get(gn)) for gn in target_groups]

    # Adiciona Build Service se baseline tiver
    bs_baseline = baseline.get("build_service")
    if bs_baseline:
        bs_group_name = bs_baseline.get("displayName", "Project Collection Build Service")
        group_items.append((bs_group_name, build_service_group))

    for group_name, group in group_items:
        if group_name == bs_baseline.get("displayName", "") if bs_baseline else False:
            # Build Service usa baseline especial
            summary, details = _compare_build_service_against_baseline(
                client, project, build_service_group, baseline
            )
            if summary is None:
                continue
        else:
            summary, details = compare_group_against_baseline(
                client, project, group, group_name, baseline
            )

        if group and summary.is_drift and group_name not in AUDIT_ONLY_GROUPS:
            descriptor = group["descriptor"]

            for detail in details:
                if not detail.is_drift or detail.remediation_action in ("NONE", "AUDIT_ONLY"):
                    continue

                if backup_data is not None:
                    with backup_lock:
                        backup_data.append(
                            {
                                "project_name": project_name,
                                "group_name": group_name,
                                "namespace_id": detail.namespace_id,
                                "token": detail.token,
                                "actual_mode": detail.actual_mode,
                                "actual_allow": detail.actual_allow,
                                "actual_deny": detail.actual_deny,
                            }
                        )

                try:
                    apply_remediation(client, detail, descriptor, dry_run)
                except Exception as exc:
                    detail.error = str(exc)
                    logger.error(
                        "Erro ao remediar projeto=%s grupo=%s ns=%s: %s",
                        project_name, group_name, detail.namespace_name, exc,
                    )

            # Atualiza status do summary
            if not dry_run:
                any_error = any(d.error for d in details)
                summary.status = "REMEDIATED" if not any_error else "ERROR"
                summary.planned_action = "APPLIED"

        summary_rows.append(summary)
        detail_rows.extend(details)

    return summary_rows, detail_rows


def run_remediation(
    org: str,
    pat: str,
    baseline: Dict,
    include_projects: Optional[List[str]] = None,
    exclude_projects: Optional[List[str]] = None,
    groups_filter: Optional[List[str]] = None,
    max_projects: Optional[int] = None,
    dry_run: bool = False,
    backup_json: Optional[str] = None,
    workers: Optional[int] = None,
) -> Tuple[List[SummaryRow], List[DetailRow]]:
    """
    1. Lista projetos.
    2. Para cada projeto (em paralelo): compara e corrige divergências do baseline.
    3. Retorna rows atualizados com o resultado.
    """
    n_workers = workers or max(1, (os.cpu_count() or 2) - 1)
    target_groups = groups_filter if groups_filter else TARGET_GROUPS

    logger.info("Listando projetos da organização...")
    lister = AdoClient(org, pat)
    all_projects = lister.list_projects_raw()
    logger.info("Total de projetos encontrados: %d", len(all_projects))

    projects = _filter_projects(all_projects, include_projects, exclude_projects, max_projects)
    logger.info("Projetos a processar: %d (workers=%d)", len(projects), n_workers)

    if dry_run:
        logger.info("*** MODO DRY-RUN: nenhuma alteração será aplicada ***")

    backup_data: List[Dict] = []
    backup_lock = threading.Lock()
    summary_rows: List[SummaryRow] = []
    detail_rows: List[DetailRow] = []

    with ThreadPoolExecutor(max_workers=n_workers) as executor:
        futures = [
            executor.submit(
                _remediate_one_project,
                org, pat, project, target_groups, baseline,
                dry_run, backup_data, backup_lock,
            )
            for project in projects
        ]

    # Coleta em ordem de submissão (determinístico)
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

    if backup_json and backup_data:
        with open(backup_json, "w", encoding="utf-8") as f:
            json.dump(
                {"timestamp": datetime.utcnow().isoformat(), "entries": backup_data},
                f, indent=2, ensure_ascii=False,
            )
        logger.info("Backup salvo em '%s'", backup_json)

    return summary_rows, detail_rows
