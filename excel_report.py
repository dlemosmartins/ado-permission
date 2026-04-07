"""
Geração do relatório Excel com abas summary, details e as novas abas
git_details, git_user_aces, env_summary e env_details.
"""

import logging
from typing import List, Optional

import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from models import DetailRow, EnvAceRow, EnvSummaryRow, RepoAceRow, SummaryRow

logger = logging.getLogger(__name__)

# Cores por status
COLORS = {
    "OK":              "C6EFCE",  # verde claro
    "DRIFT":           "FFEB9C",  # amarelo
    "REMEDIATED":      "BDD7EE",  # azul claro
    "ERROR":           "FFC7CE",  # vermelho claro
    "GROUP_NOT_FOUND": "F2DCDB",  # rosa
    "AUDIT_ONLY":      "E2EFDA",  # verde bem claro
}

HEADER_FILL = PatternFill("solid", fgColor="4472C4")
HEADER_FONT = Font(bold=True, color="FFFFFF")


def _header(ws, values: List[str]) -> None:
    ws.append(values)
    for col_idx, _ in enumerate(values, 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = HEADER_FILL
        cell.font = HEADER_FONT
        cell.alignment = Alignment(horizontal="center")


def _color_row(ws, row_idx: int, status: str) -> None:
    color = COLORS.get(status)
    if not color:
        return
    fill = PatternFill("solid", fgColor=color)
    for cell in ws[row_idx]:
        cell.fill = fill


def _autofit(ws) -> None:
    for col in ws.columns:
        max_len = max((len(str(c.value or "")) for c in col), default=0)
        ws.column_dimensions[get_column_letter(col[0].column)].width = min(max_len + 4, 60)


def _write_summary_sheet(ws, summary_rows: List[SummaryRow]) -> None:
    _header(ws, [
        "project_name", "project_id", "group_name", "group_found",
        "is_drift", "status", "planned_action",
    ])
    for i, row in enumerate(summary_rows, start=2):
        ws.append([
            row.project_name,
            row.project_id,
            row.group_name,
            "YES" if row.group_found else "NO",
            "YES" if row.is_drift else "NO",
            row.status,
            row.planned_action,
        ])
        _color_row(ws, i, row.status)
    ws.freeze_panes = "A2"
    _autofit(ws)


def _write_details_sheet(ws, detail_rows: List[DetailRow]) -> None:
    _header(ws, [
        "project_name", "project_id", "group_name",
        "namespace_name", "namespace_id", "token",
        "baseline_mode", "baseline_allow", "baseline_deny",
        "actual_mode", "actual_allow", "actual_deny",
        "is_drift", "remediation_action", "applied", "error",
    ])
    for i, row in enumerate(detail_rows, start=2):
        ws.append([
            row.project_name,
            row.project_id,
            row.group_name,
            row.namespace_name,
            row.namespace_id,
            row.token,
            row.baseline_mode,
            row.baseline_allow,
            row.baseline_deny,
            row.actual_mode,
            row.actual_allow,
            row.actual_deny,
            "YES" if row.is_drift else "NO",
            row.remediation_action,
            "YES" if row.applied else "NO",
            row.error or "",
        ])
        status = "ERROR" if row.error else ("DRIFT" if row.is_drift else "OK")
        _color_row(ws, i, status)
    ws.freeze_panes = "A2"
    _autofit(ws)


def _write_git_user_aces_sheet(ws, ace_rows: List[RepoAceRow]) -> None:
    _header(ws, [
        "project_name", "project_id", "repo_name", "repo_id",
        "token", "descriptor_key", "display_name",
        "is_group", "is_build_service", "is_default_team",
        "remediation_action", "applied", "error",
    ])
    for i, row in enumerate(ace_rows, start=2):
        ws.append([
            row.project_name,
            row.project_id,
            row.repo_name,
            row.repo_id,
            row.token,
            row.descriptor_key,
            row.display_name,
            "YES" if row.is_group else "NO",
            "YES" if row.is_build_service else "NO",
            "YES" if row.is_default_team else "NO",
            row.remediation_action,
            "YES" if row.applied else "NO",
            row.error or "",
        ])
        if row.error:
            status = "ERROR"
        elif row.remediation_action == "REMOVE_DIRECT_USER_ACE" and row.applied:
            status = "REMEDIATED"
        elif row.remediation_action == "REMOVE_DIRECT_USER_ACE":
            status = "DRIFT"
        else:
            status = "OK"
        _color_row(ws, i, status)
    ws.freeze_panes = "A2"
    _autofit(ws)


def _write_env_summary_sheet(ws, env_summary_rows: List[EnvSummaryRow]) -> None:
    _header(ws, [
        "project_name", "project_id", "env_id", "env_name",
        "is_drift", "status", "planned_action",
    ])
    for i, row in enumerate(env_summary_rows, start=2):
        ws.append([
            row.project_name,
            row.project_id,
            row.env_id,
            row.env_name,
            "YES" if row.is_drift else "NO",
            row.status,
            row.planned_action,
        ])
        _color_row(ws, i, row.status)
    ws.freeze_panes = "A2"
    _autofit(ws)


def _write_env_details_sheet(ws, env_ace_rows: List[EnvAceRow]) -> None:
    _header(ws, [
        "project_name", "project_id", "env_id", "env_name",
        "group_name", "descriptor_key",
        "baseline_mode", "baseline_allow", "baseline_deny",
        "actual_mode", "actual_allow", "actual_deny",
        "is_drift", "remediation_action", "applied", "error",
    ])
    for i, row in enumerate(env_ace_rows, start=2):
        ws.append([
            row.project_name,
            row.project_id,
            row.env_id,
            row.env_name,
            row.group_name,
            row.descriptor_key,
            row.baseline_mode,
            row.baseline_allow,
            row.baseline_deny,
            row.actual_mode,
            row.actual_allow,
            row.actual_deny,
            "YES" if row.is_drift else "NO",
            row.remediation_action,
            "YES" if row.applied else "NO",
            row.error or "",
        ])
        if row.error:
            status = "ERROR"
        elif row.is_drift and row.applied:
            status = "REMEDIATED"
        elif row.is_drift:
            status = "DRIFT"
        else:
            status = "OK"
        _color_row(ws, i, status)
    ws.freeze_panes = "A2"
    _autofit(ws)


def write_xlsx(
    summary_rows: List[SummaryRow],
    detail_rows: List[DetailRow],
    out_path: str,
    *,
    repo_detail_rows: Optional[List[DetailRow]] = None,
    repo_ace_rows: Optional[List[RepoAceRow]] = None,
    env_summary_rows: Optional[List[EnvSummaryRow]] = None,
    env_role_rows: Optional[List[EnvAceRow]] = None,
) -> None:
    wb = openpyxl.Workbook()
    first_sheet = wb.active
    sheets_created = []

    def _get_or_create(title: str) -> object:
        """Reutiliza a aba inicial vazia (obrigatória no openpyxl) para a primeira aba."""
        if not sheets_created:
            ws = first_sheet
            ws.title = title
        else:
            ws = wb.create_sheet(title)
        sheets_created.append(title)
        return ws

    # ── Aba summary (groups/pipelines) — só cria se houver dados ─────────────
    if summary_rows:
        _write_summary_sheet(_get_or_create("summary"), summary_rows)

    # ── Aba details (groups/pipelines) — só cria se houver dados ─────────────
    if detail_rows:
        _write_details_sheet(_get_or_create("details"), detail_rows)

    # ── Aba git_details ───────────────────────────────────────────────────────
    if repo_detail_rows:
        _write_details_sheet(_get_or_create("git_details"), repo_detail_rows)

    # ── Aba git_user_aces ─────────────────────────────────────────────────────
    if repo_ace_rows is not None:
        _write_git_user_aces_sheet(_get_or_create("git_user_aces"), repo_ace_rows)

    # ── Aba env_summary ───────────────────────────────────────────────────────
    if env_summary_rows:
        _write_env_summary_sheet(_get_or_create("env_summary"), env_summary_rows)

    # ── Aba env_details ───────────────────────────────────────────────────────
    if env_role_rows is not None:
        _write_env_details_sheet(_get_or_create("env_details"), env_role_rows)

    # Garante que o workbook sempre tenha pelo menos uma aba
    if not sheets_created:
        first_sheet.title = "sem_dados"

    wb.save(out_path)
    logger.info("Relatório salvo em '%s'", out_path)
