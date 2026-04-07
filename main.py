"""
ado-permissions – Auditoria e remediação de permissões no Azure DevOps.

Modos:
  capture-baseline       Captura o baseline de grupos dos namespaces padrão.
  audit-xlsx             Compara todos os projetos com o baseline e gera Excel.
  remediate-defaults     Corrige divergências do baseline e gera Excel.
  capture-git-baseline   Captura o baseline de permissões de repositórios Git.
  audit-git-repos        Audita permissões de repos Git e gera Excel.
  remediate-git-repos    Remedia permissões de repos Git e remove usuários diretos.
  capture-env-baseline   Captura o baseline de roles de um Pipeline Environment.
  audit-environments     Audita roles de environments e gera Excel.
  remediate-environments Remedia roles de environments.

Exemplos:
  python main.py capture-baseline --org minha-org --pat XXXX --project "Projeto-Modelo" --out baseline.json
  python main.py audit-xlsx --org minha-org --pat XXXX --baseline baseline.json --out output/audit.xlsx
  python main.py remediate-defaults --org minha-org --pat XXXX --baseline baseline.json --out output/remediation.xlsx
  python main.py capture-git-baseline --org minha-org --pat XXXX --project "Projeto-Modelo" --out git_baseline.json
  python main.py audit-git-repos --org minha-org --pat XXXX --git-baseline git_baseline.json --out output/git_audit.xlsx
  python main.py remediate-git-repos --org minha-org --pat XXXX --git-baseline git_baseline.json --dry-run --out output/git_dryrun.xlsx
  python main.py capture-env-baseline --org minha-org --pat XXXX --project "Projeto-Modelo" --env-id 1 --out env_baseline.json
  python main.py audit-environments --org minha-org --pat XXXX --env-baseline env_baseline.json --out output/env_audit.xlsx
  python main.py remediate-environments --org minha-org --pat XXXX --env-baseline env_baseline.json --dry-run --out output/env_dryrun.xlsx
"""

import argparse
import logging
import os
import sys

from ado_client import AdoClient
from audit import run_audit
from baseline import (
    capture_baseline,
    capture_env_baseline,
    capture_git_baseline,
    load_baseline,
    load_env_baseline,
    load_git_baseline,
)
from excel_report import write_xlsx
from environments import run_env_audit, run_env_remediation
from git_repos import run_git_audit, run_git_remediation
from remediate import run_remediation


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )


def _ensure_output_dir(path: str) -> None:
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)


# ─────────────────────────────────────────────────────────────────────────────
# Handlers — baseline de grupos
# ─────────────────────────────────────────────────────────────────────────────

def cmd_capture_baseline(args: argparse.Namespace) -> None:
    client = AdoClient(args.org, args.pat)
    capture_baseline(client, args.project, args.out)


def cmd_audit(args: argparse.Namespace) -> None:
    _ensure_output_dir(args.out)
    baseline = load_baseline(args.baseline)

    summary, details = run_audit(
        org=args.org,
        pat=args.pat,
        baseline=baseline,
        include_projects=args.include_project or None,
        exclude_projects=args.exclude_project or None,
        groups_filter=args.groups or None,
        max_projects=args.max_projects,
    )

    write_xlsx(summary, details, args.out)

    total = len(summary)
    drifts = sum(1 for r in summary if r.is_drift)
    errors = sum(1 for r in summary if r.status == "ERROR")
    not_found = sum(1 for r in summary if r.status == "GROUP_NOT_FOUND")

    print(f"\n{'-'*50}")
    print(f"  Total de registros : {total}")
    print(f"  OK                 : {total - drifts - errors - not_found}")
    print(f"  DRIFT              : {drifts}")
    print(f"  GROUP_NOT_FOUND    : {not_found}")
    print(f"  ERROR              : {errors}")
    print(f"{'-'*50}")
    print(f"  Relatório: {args.out}")


def cmd_remediate(args: argparse.Namespace) -> None:
    _ensure_output_dir(args.out)
    baseline = load_baseline(args.baseline)

    if args.dry_run:
        print("\n*** MODO DRY-RUN: nenhuma alteração será aplicada ***\n")

    summary, details = run_remediation(
        org=args.org,
        pat=args.pat,
        baseline=baseline,
        include_projects=args.include_project or None,
        exclude_projects=args.exclude_project or None,
        groups_filter=args.groups or None,
        max_projects=args.max_projects,
        dry_run=args.dry_run,
        backup_json=args.backup_json,
    )

    write_xlsx(summary, details, args.out)

    total = len(summary)
    remediated = sum(1 for r in summary if r.status == "REMEDIATED")
    drifts = sum(1 for r in summary if r.status == "DRIFT")
    errors = sum(1 for r in summary if r.status == "ERROR")

    print(f"\n{'-'*50}")
    print(f"  Total de registros : {total}")
    print(f"  REMEDIATED         : {remediated}")
    print(f"  DRIFT (pendente)   : {drifts}")
    print(f"  ERROR              : {errors}")
    if args.dry_run:
        print("  (dry-run: nada foi alterado)")
    print(f"{'-'*50}")
    print(f"  Relatório: {args.out}")


# ─────────────────────────────────────────────────────────────────────────────
# Handlers — Git Repositories
# ─────────────────────────────────────────────────────────────────────────────

def cmd_capture_git_baseline(args: argparse.Namespace) -> None:
    client = AdoClient(args.org, args.pat)
    capture_git_baseline(client, args.project, args.out)


def cmd_audit_git(args: argparse.Namespace) -> None:
    _ensure_output_dir(args.out)
    git_baseline = load_git_baseline(args.git_baseline)

    detail_rows, ace_rows = run_git_audit(
        org=args.org,
        pat=args.pat,
        git_baseline=git_baseline,
        include_projects=args.include_project or None,
        exclude_projects=args.exclude_project or None,
        max_projects=args.max_projects,
    )

    write_xlsx([], [], args.out, repo_detail_rows=detail_rows, repo_ace_rows=ace_rows)

    total_repos = len({r.token for r in detail_rows})
    drifts = sum(1 for r in detail_rows if r.is_drift)
    users_found = sum(1 for r in ace_rows if r.remediation_action == "REMOVE_DIRECT_USER_ACE")

    print(f"\n{'-'*50}")
    print(f"  Tokens verificados : {total_repos}")
    print(f"  ACL DRIFT          : {drifts}")
    print(f"  Usuários diretos   : {users_found}")
    print(f"{'-'*50}")
    print(f"  Relatório: {args.out}")


def cmd_remediate_git(args: argparse.Namespace) -> None:
    _ensure_output_dir(args.out)
    git_baseline = load_git_baseline(args.git_baseline)

    if args.dry_run:
        print("\n*** MODO DRY-RUN: nenhuma alteração será aplicada ***\n")

    detail_rows, ace_rows = run_git_remediation(
        org=args.org,
        pat=args.pat,
        git_baseline=git_baseline,
        include_projects=args.include_project or None,
        exclude_projects=args.exclude_project or None,
        max_projects=args.max_projects,
        dry_run=args.dry_run,
    )

    write_xlsx([], [], args.out, repo_detail_rows=detail_rows, repo_ace_rows=ace_rows)

    applied = sum(1 for r in ace_rows if r.applied)
    errors = sum(1 for r in ace_rows if r.error) + sum(1 for r in detail_rows if r.error)

    print(f"\n{'-'*50}")
    print(f"  ACL rows           : {len(detail_rows)}")
    print(f"  Usuários removidos : {applied}")
    print(f"  ERROR              : {errors}")
    if args.dry_run:
        print("  (dry-run: nada foi alterado)")
    print(f"{'-'*50}")
    print(f"  Relatório: {args.out}")


# ─────────────────────────────────────────────────────────────────────────────
# Handlers — Environments
# ─────────────────────────────────────────────────────────────────────────────

def cmd_capture_env_baseline(args: argparse.Namespace) -> None:
    client = AdoClient(args.org, args.pat)
    capture_env_baseline(client, args.project, args.env_id, args.out)


def cmd_audit_env(args: argparse.Namespace) -> None:
    _ensure_output_dir(args.out)
    env_baseline = load_env_baseline(args.env_baseline)

    env_summary, env_aces = run_env_audit(
        org=args.org,
        pat=args.pat,
        env_baseline=env_baseline,
        include_projects=args.include_project or None,
        exclude_projects=args.exclude_project or None,
        max_projects=args.max_projects,
    )

    write_xlsx([], [], args.out, env_summary_rows=env_summary, env_role_rows=env_aces)

    total = len(env_summary)
    drifts = sum(1 for r in env_summary if r.is_drift)
    errors = sum(1 for r in env_summary if r.status == "ERROR")

    print(f"\n{'-'*50}")
    print(f"  Environments       : {total}")
    print(f"  DRIFT              : {drifts}")
    print(f"  ERROR              : {errors}")
    print(f"{'-'*50}")
    print(f"  Relatório: {args.out}")


def cmd_remediate_env(args: argparse.Namespace) -> None:
    _ensure_output_dir(args.out)
    env_baseline = load_env_baseline(args.env_baseline)

    if args.dry_run:
        print("\n*** MODO DRY-RUN: nenhuma alteração será aplicada ***\n")

    env_summary, env_aces = run_env_remediation(
        org=args.org,
        pat=args.pat,
        env_baseline=env_baseline,
        include_projects=args.include_project or None,
        exclude_projects=args.exclude_project or None,
        max_projects=args.max_projects,
        dry_run=args.dry_run,
    )

    write_xlsx([], [], args.out, env_summary_rows=env_summary, env_role_rows=env_aces)

    total = len(env_summary)
    remediated = sum(1 for r in env_summary if r.status == "REMEDIATED")
    errors = sum(1 for r in env_summary if r.status == "ERROR")

    print(f"\n{'-'*50}")
    print(f"  Environments       : {total}")
    print(f"  REMEDIATED         : {remediated}")
    print(f"  ERROR              : {errors}")
    if args.dry_run:
        print("  (dry-run: nada foi alterado)")
    print(f"{'-'*50}")
    print(f"  Relatório: {args.out}")


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Auditoria e remediação de permissões no Azure DevOps.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--verbose", "-v", action="store_true", help="Log detalhado (DEBUG)")

    sub = parser.add_subparsers(dest="command", required=True)

    # ── capture-baseline ──────────────────────────────────────────────────────
    p_cap = sub.add_parser("capture-baseline", help="Captura o baseline de grupos padrão.")
    p_cap.add_argument("--org", required=True)
    p_cap.add_argument("--pat", required=True)
    p_cap.add_argument("--project", required=True)
    p_cap.add_argument("--out", default="baseline_default_groups.json")

    # ── audit-xlsx ────────────────────────────────────────────────────────────
    p_aud = sub.add_parser("audit-xlsx", help="Audita grupos e gera relatório Excel.")
    p_aud.add_argument("--org", required=True)
    p_aud.add_argument("--pat", required=True)
    p_aud.add_argument("--baseline", default="baseline_default_groups.json")
    p_aud.add_argument("--out", default="output/ado_audit.xlsx")
    _add_filter_args(p_aud)

    # ── remediate-defaults ────────────────────────────────────────────────────
    p_rem = sub.add_parser("remediate-defaults", help="Corrige divergências do baseline.")
    p_rem.add_argument("--org", required=True)
    p_rem.add_argument("--pat", required=True)
    p_rem.add_argument("--baseline", default="baseline_default_groups.json")
    p_rem.add_argument("--out", default="output/ado_remediation.xlsx")
    p_rem.add_argument("--dry-run", action="store_true")
    p_rem.add_argument("--backup-json")
    _add_filter_args(p_rem)

    # ── capture-git-baseline ──────────────────────────────────────────────────
    p_cgb = sub.add_parser("capture-git-baseline", help="Captura o baseline de repos Git.")
    p_cgb.add_argument("--org", required=True)
    p_cgb.add_argument("--pat", required=True)
    p_cgb.add_argument("--project", required=True)
    p_cgb.add_argument("--out", default="git_baseline.json")

    # ── audit-git-repos ───────────────────────────────────────────────────────
    p_agr = sub.add_parser("audit-git-repos", help="Audita permissões de repositórios Git.")
    p_agr.add_argument("--org", required=True)
    p_agr.add_argument("--pat", required=True)
    p_agr.add_argument("--git-baseline", default="git_baseline.json")
    p_agr.add_argument("--out", default="output/git_audit.xlsx")
    _add_project_filter_args(p_agr)

    # ── remediate-git-repos ───────────────────────────────────────────────────
    p_rgr = sub.add_parser("remediate-git-repos", help="Remedia permissões de repositórios Git.")
    p_rgr.add_argument("--org", required=True)
    p_rgr.add_argument("--pat", required=True)
    p_rgr.add_argument("--git-baseline", default="git_baseline.json")
    p_rgr.add_argument("--out", default="output/git_remediation.xlsx")
    p_rgr.add_argument("--dry-run", action="store_true")
    _add_project_filter_args(p_rgr)

    # ── capture-env-baseline ──────────────────────────────────────────────────
    p_ceb = sub.add_parser("capture-env-baseline", help="Captura o baseline de um Pipeline Environment.")
    p_ceb.add_argument("--org", required=True)
    p_ceb.add_argument("--pat", required=True)
    p_ceb.add_argument("--project", required=True)
    p_ceb.add_argument("--env-id", type=int, required=True,
                        help="ID do environment no projeto modelo.")
    p_ceb.add_argument("--out", default="env_baseline.json")

    # ── audit-environments ────────────────────────────────────────────────────
    p_aenv = sub.add_parser("audit-environments", help="Audita roles de Pipeline Environments.")
    p_aenv.add_argument("--org", required=True)
    p_aenv.add_argument("--pat", required=True)
    p_aenv.add_argument("--env-baseline", default="env_baseline.json")
    p_aenv.add_argument("--out", default="output/env_audit.xlsx")
    _add_project_filter_args(p_aenv)

    # ── remediate-environments ────────────────────────────────────────────────
    p_renv = sub.add_parser("remediate-environments", help="Remedia roles de Pipeline Environments.")
    p_renv.add_argument("--org", required=True)
    p_renv.add_argument("--pat", required=True)
    p_renv.add_argument("--env-baseline", default="env_baseline.json")
    p_renv.add_argument("--out", default="output/env_remediation.xlsx")
    p_renv.add_argument("--dry-run", action="store_true")
    _add_project_filter_args(p_renv)

    return parser


def _add_filter_args(p: argparse.ArgumentParser) -> None:
    """Filtros de projeto + grupos — para audit-xlsx e remediate-defaults."""
    p.add_argument("--include-project", nargs="+", metavar="PROJECT")
    p.add_argument("--exclude-project", nargs="+", metavar="PROJECT")
    p.add_argument("--groups", nargs="+", metavar="GROUP",
                   help="Filtra quais grupos processar (somente audit-xlsx / remediate-defaults).")
    p.add_argument("--max-projects", type=int, default=None)


def _add_project_filter_args(p: argparse.ArgumentParser) -> None:
    """Filtros de projeto apenas (sem --groups) — para git e environments."""
    p.add_argument("--include-project", nargs="+", metavar="PROJECT")
    p.add_argument("--exclude-project", nargs="+", metavar="PROJECT")
    p.add_argument("--max-projects", type=int, default=None)


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    _setup_logging(args.verbose)

    try:
        if args.command == "capture-baseline":
            cmd_capture_baseline(args)
        elif args.command == "audit-xlsx":
            cmd_audit(args)
        elif args.command == "remediate-defaults":
            cmd_remediate(args)
        elif args.command == "capture-git-baseline":
            cmd_capture_git_baseline(args)
        elif args.command == "audit-git-repos":
            cmd_audit_git(args)
        elif args.command == "remediate-git-repos":
            cmd_remediate_git(args)
        elif args.command == "capture-env-baseline":
            cmd_capture_env_baseline(args)
        elif args.command == "audit-environments":
            cmd_audit_env(args)
        elif args.command == "remediate-environments":
            cmd_remediate_env(args)
    except KeyboardInterrupt:
        print("\nInterrompido pelo usuário.")
        sys.exit(1)
    except Exception as exc:
        logging.getLogger(__name__).error("Erro fatal: %s", exc, exc_info=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
