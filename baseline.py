"""
Captura e leitura do baseline de permissões dos grupos padrão.
"""

import json
import logging
from typing import Dict, List, Optional

from ado_client import AdoClient
from security_utils import resolve_ace

logger = logging.getLogger(__name__)

# Grupos padrão que o script controla
TARGET_GROUPS = [
    "Build Administrators",
    "Contributors",
    "Project Administrators",
    "Project Valid Users",
    "Readers",
    "Release Administrators",
]

# Grupos que são apenas auditados (nunca remediados)
AUDIT_ONLY_GROUPS = {"Project Administrators"}

# Namespaces controlados e os templates de token por projeto
CONTROLLED_NAMESPACES = [
    {
        "id": "52d39943-cb85-4d7f-8fa8-c6baac873819",
        "name": "Project",
        "token_template": "$PROJECT:vstfs:///Classification/TeamProject/{project_id}",
    },
    {
        "id": "bb50f182-8e5e-40b8-bc21-e8752a1e7ae2",
        "name": "Tagging",
        "token_template": "/TaggingRoot/Project/{project_id}",
    },
    {
        "id": "33344d9c-fc72-4d6f-aba5-fa317101a7e9",
        "name": "Build",
        "token_template": "{project_id}",
    },
    {
        "id": "83d4c2e6-e57d-4d6e-892b-b87222b7ad20",
        "name": "Environment",
        "token_template": "Environments/{project_id}",
    },
    # ReleaseManagement (c788c7d8-...) — incluir apenas se a organização tiver
    # Classic Releases habilitado. Retorna HTTP 500 em orgs sem esse recurso.
    # Descomente a entrada abaixo quando necessário:
    # {
    #     "id": "c788c7d8-7127-4085-8bcb-b33038e2a075",
    #     "name": "ReleaseManagement",
    #     "token_template": "{project_id}",
    # },
]

# Namespace e tokens para repositórios Git
GIT_NAMESPACE_ID = "2e9eb7ed-3c0a-47d4-87c1-0ffdd275fd87"
GIT_TOKEN_ALL = "repoV2/{project_id}"           # all-repositories token
GIT_TOKEN_REPO = "repoV2/{project_id}/{repo_id}"  # per-repository token

# Namespace e tokens para Pipeline Environments (nível de env específico)
ENV_NAMESPACE_ID = "83d4c2e6-e57d-4d6e-892b-b87222b7ad20"
ENV_TOKEN_ENV = "Environments/{project_id}/{env_id}"  # per-environment token

# Padrão para identificar o Build Service do projeto
BUILD_SERVICE_DISPLAY_NAME = "Project Collection Build Service"


def match_build_service_group(groups: List[Dict]) -> Optional[Dict]:
    """
    Procura o 'Project Collection Build Service' primeiro na lista de Graph groups
    (retornada por list_project_groups). Se não encontrar — o que é comum pois o
    Build Service aparece como identidade de usuário, não como grupo Graph — retorna None.
    """
    for group in groups:
        if BUILD_SERVICE_DISPLAY_NAME in group.get("displayName", ""):
            return group
    return None


def find_build_service_identity(client: AdoClient, project_id: str) -> Optional[Dict]:
    """
    Busca o identity 'Project Collection Build Service ({projeto})' via Identity API.
    Retorna dict com {"descriptor": str, "displayName": str} ou None.

    O Build Service aparece como identidade de usuário no contexto de segurança,
    não como Graph group, por isso não é retornado por list_project_groups.
    """
    try:
        # Tenta via Identity API com searchFilter
        resp = client._http.get(
            f"https://vssps.dev.azure.com/{client.org}/_apis/identities",
            params={
                "searchFilter": "General",
                "filterValue": BUILD_SERVICE_DISPLAY_NAME,
                "queryMembership": "None",
                "api-version": "7.1",
            },
        )
        if resp.status_code == 200:
            data = resp.json()
            for identity in data.get("value", []):
                display = identity.get("providerDisplayName", "") or identity.get("subjectDescriptor", "")
                if BUILD_SERVICE_DISPLAY_NAME in display:
                    # Converte para o formato de descriptor esperado pelas ACLs
                    subject_desc = identity.get("subjectDescriptor", "")
                    acl_descriptor = (
                        f"Microsoft.TeamFoundation.Identity;{identity['id']}"
                        if not subject_desc.startswith("vssgp.")
                        else subject_desc
                    )
                    return {
                        "descriptor": acl_descriptor,
                        "displayName": display,
                        "id": identity.get("id", ""),
                    }
    except Exception as exc:
        logger.debug("find_build_service_identity falhou para projeto %s: %s", project_id, exc)
    return None


def match_builtin_groups(groups: List[Dict]) -> Dict[str, Dict]:
    """
    Recebe a lista de grupos retornada pela API e retorna um dicionário
    {nome_curto: grupo} para os grupos padrão.

    O match é feito pelo sufixo do principalName: [projeto]\\Readers → "Readers".
    """
    matched: Dict[str, Dict] = {}
    for group in groups:
        principal = group.get("principalName", "")
        if "\\" in principal:
            short_name = principal.split("\\", 1)[1]
        else:
            short_name = principal

        if short_name in TARGET_GROUPS:
            matched[short_name] = group

    return matched


def _resolve_ace(acl: Dict | None, descriptor: str) -> Dict:
    mode, allow, deny = resolve_ace(acl, descriptor)
    return {"mode": mode, "allow": allow, "deny": deny}


def capture_baseline(client: AdoClient, project_name: str, out_file: str) -> None:
    """
    Lê as ACLs dos grupos padrão no projeto modelo e salva o baseline em JSON.
    """
    logger.info("Capturando baseline do projeto '%s'", project_name)

    project = client.get_project(project_name)
    project_id = project["id"]
    logger.info("Projeto encontrado: %s (id=%s)", project["name"], project_id)

    scope_descriptor = client.get_project_scope_descriptor(project_id)
    groups = client.list_project_groups(scope_descriptor)
    builtin = match_builtin_groups(groups)

    logger.info("Grupos padrão encontrados: %s", list(builtin.keys()))

    baseline: Dict = {
        "metadata": {
            "source_project": project["name"],
            "source_project_id": project_id,
        },
        "groups": {},
    }

    for group_name in TARGET_GROUPS:
        group = builtin.get(group_name)
        if not group:
            logger.warning("Grupo '%s' não encontrado no projeto modelo – ignorado", group_name)
            continue

        descriptor = group["descriptor"]
        entries = []

        for ns in CONTROLLED_NAMESPACES:
            token = ns["token_template"].format(project_id=project_id)
            try:
                acl = client.query_acl(ns["id"], token, descriptor)
                ace = _resolve_ace(acl, descriptor)
            except Exception as exc:
                logger.error(
                    "Erro ao consultar ACL grupo=%s ns=%s: %s", group_name, ns["name"], exc
                )
                ace = {"mode": "inherit", "allow": 0, "deny": 0}

            entries.append(
                {
                    "namespace_id": ns["id"],
                    "namespace_name": ns["name"],
                    "token_template": ns["token_template"],
                    "mode": ace["mode"],
                    "allow": ace["allow"],
                    "deny": ace["deny"],
                }
            )
            logger.debug(
                "  %s / %s → mode=%s allow=%s deny=%s",
                group_name, ns["name"], ace["mode"], ace["allow"], ace["deny"],
            )

        baseline["groups"][group_name] = {"entries": entries}

    # --- Captura permissões do Build Service no namespace Build ---
    build_service_group = match_build_service_group(groups)
    if build_service_group:
        descriptor = build_service_group["descriptor"]
        build_ns = next(
            (ns for ns in CONTROLLED_NAMESPACES if ns["name"] == "Build"), None
        )
        if build_ns:
            token = build_ns["token_template"].format(project_id=project_id)
            try:
                acl = client.query_acl(build_ns["id"], token, descriptor)
                ace = _resolve_ace(acl, descriptor)
            except Exception as exc:
                logger.error("Erro Build Service Build ns: %s", exc)
                ace = {"mode": "inherit", "allow": 0, "deny": 0}

            baseline["build_service"] = {
                "displayName": build_service_group["displayName"],
                "entries": [
                    {
                        "namespace_id": build_ns["id"],
                        "namespace_name": "Build",
                        "token_template": build_ns["token_template"],
                        "mode": ace["mode"],
                        "allow": ace["allow"],
                        "deny": ace["deny"],
                    }
                ],
            }
            logger.info(
                "Build Service '%s' capturado: mode=%s allow=%s deny=%s",
                build_service_group["displayName"],
                ace["mode"], ace["allow"], ace["deny"],
            )
    else:
        logger.warning("Build Service não encontrado no projeto modelo — ignorado")

    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(baseline, f, indent=2, ensure_ascii=False)

    logger.info("Baseline salvo em '%s'", out_file)


def load_baseline(file_path: str) -> Dict:
    with open(file_path, "r", encoding="utf-8") as f:
        return json.load(f)


# ─────────────────────────────────────────────────────────────────────────────
# Git Repositories baseline
# ─────────────────────────────────────────────────────────────────────────────

def capture_git_baseline(
    client: AdoClient, project_name: str, out_file: str
) -> None:
    """
    Captura as permissões do token all-repositories (repoV2/{project_id})
    para os grupos padrão e o Build Service do projeto modelo.

    Salva em out_file (default: git_baseline.json):
    {
      "metadata": {"source_project": "...", "source_project_id": "..."},
      "groups": {
        "Readers": {"mode": "...", "allow": N, "deny": N},
        "Project Collection Build Service": {"mode": "...", "allow": N, "deny": N}
      }
    }
    """
    logger.info("Capturando git baseline do projeto '%s'", project_name)

    project = client.get_project(project_name)
    project_id = project["id"]

    scope_descriptor = client.get_project_scope_descriptor(project_id)
    groups = client.list_project_groups(scope_descriptor)
    builtin = match_builtin_groups(groups)

    token = GIT_TOKEN_ALL.format(project_id=project_id)

    git_baseline: Dict = {
        "metadata": {
            "source_project": project["name"],
            "source_project_id": project_id,
        },
        "groups": {},
    }

    # Grupos padrão
    for group_name in TARGET_GROUPS:
        group = builtin.get(group_name)
        if not group:
            logger.warning("Grupo '%s' não encontrado — ignorado no git baseline", group_name)
            continue
        descriptor = group["descriptor"]
        try:
            acl = client.query_acl(GIT_NAMESPACE_ID, token, descriptor)
            ace = _resolve_ace(acl, descriptor)
        except Exception as exc:
            logger.error("Erro ACL git grupo=%s: %s", group_name, exc)
            ace = {"mode": "inherit", "allow": 0, "deny": 0}

        git_baseline["groups"][group_name] = ace
        logger.debug("  %s → mode=%s allow=%s deny=%s", group_name, ace["mode"], ace["allow"], ace["deny"])

    # Build Service
    build_service_group = match_build_service_group(groups)
    if build_service_group:
        descriptor = build_service_group["descriptor"]
        try:
            acl = client.query_acl(GIT_NAMESPACE_ID, token, descriptor)
            ace = _resolve_ace(acl, descriptor)
        except Exception as exc:
            logger.error("Erro ACL git Build Service: %s", exc)
            ace = {"mode": "inherit", "allow": 0, "deny": 0}

        git_baseline["groups"][BUILD_SERVICE_DISPLAY_NAME] = ace
        logger.debug(
            "  %s → mode=%s allow=%s deny=%s",
            BUILD_SERVICE_DISPLAY_NAME, ace["mode"], ace["allow"], ace["deny"],
        )
    else:
        logger.warning("Build Service não encontrado no projeto modelo — ignorado no git baseline")

    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(git_baseline, f, indent=2, ensure_ascii=False)

    logger.info("Git baseline salvo em '%s'", out_file)


def load_git_baseline(file_path: str) -> Dict:
    with open(file_path, "r", encoding="utf-8") as f:
        return json.load(f)


# ─────────────────────────────────────────────────────────────────────────────
# Environments baseline
# ─────────────────────────────────────────────────────────────────────────────

def capture_env_baseline(
    client: AdoClient, project_name: str, env_id: int, out_file: str
) -> None:
    """
    Captura as ACEs do nível de environment específico (Environments/{project_id}/{env_id})
    para os grupos padrão do projeto modelo.

    Salva em out_file (default: env_baseline.json):
    {
      "metadata": {"source_project": "...", "source_project_id": "...", "env_id": N},
      "namespace_id": "83d4c2e6-...",
      "token_template": "Environments/{project_id}/{env_id}",
      "groups": {
        "Contributors": {"mode": "inherit", "allow": 0, "deny": 0},
        ...
      }
    }
    """
    logger.info("Capturando env baseline do projeto '%s', environment id=%d", project_name, env_id)

    project = client.get_project(project_name)
    project_id = project["id"]

    scope_descriptor = client.get_project_scope_descriptor(project_id)
    groups = client.list_project_groups(scope_descriptor)
    builtin = match_builtin_groups(groups)

    token = ENV_TOKEN_ENV.format(project_id=project_id, env_id=env_id)

    env_baseline: Dict = {
        "metadata": {
            "source_project": project["name"],
            "source_project_id": project_id,
            "env_id": env_id,
        },
        "namespace_id": ENV_NAMESPACE_ID,
        "token_template": ENV_TOKEN_ENV,
        "groups": {},
    }

    for group_name in TARGET_GROUPS:
        group = builtin.get(group_name)
        if not group:
            logger.warning("Grupo '%s' não encontrado no projeto modelo — ignorado", group_name)
            continue
        descriptor = group["descriptor"]
        try:
            acl = client.query_acl(ENV_NAMESPACE_ID, token, descriptor)
            ace = _resolve_ace(acl, descriptor)
        except Exception as exc:
            logger.error("Erro ACL env grupo=%s: %s", group_name, exc)
            ace = {"mode": "inherit", "allow": 0, "deny": 0}

        env_baseline["groups"][group_name] = ace
        logger.debug("  %s → mode=%s allow=%s deny=%s", group_name, ace["mode"], ace["allow"], ace["deny"])

    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(env_baseline, f, indent=2, ensure_ascii=False)

    logger.info("Env baseline salvo em '%s'", out_file)


def load_env_baseline(file_path: str) -> Dict:
    with open(file_path, "r", encoding="utf-8") as f:
        return json.load(f)


