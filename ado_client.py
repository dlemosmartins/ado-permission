"""
Camada de acesso à API do Azure DevOps usando o SDK oficial Python (v7.1).
Cobre: Projects (Core), Graph (descriptors + groups) e Security (ACL/ACE).
"""

import logging
from typing import Dict, List, Optional

from azure.devops.connection import Connection
from msrest.authentication import BasicAuthentication

from security_utils import to_security_descriptor

logger = logging.getLogger(__name__)


class AdoClient:
    def __init__(self, org: str, pat: str):
        self.org = org
        self._pat = pat
        creds = BasicAuthentication("", pat)
        self._conn = Connection(
            base_url=f"https://dev.azure.com/{org}",
            creds=creds,
        )
        self.__core = None
        self.__graph = None
        self.__security = None
        self.__http = None

    # ------------------------------------------------------------------
    # Clientes SDK (lazy init)
    # ------------------------------------------------------------------

    @property
    def _core(self):
        if self.__core is None:
            self.__core = self._conn.clients_v7_1.get_core_client()
        return self.__core

    @property
    def _graph(self):
        if self.__graph is None:
            self.__graph = self._conn.clients_v7_1.get_graph_client()
        return self.__graph

    @property
    def _security(self):
        if self.__security is None:
            self.__security = self._conn.clients_v7_1.get_security_client()
        return self.__security

    # ------------------------------------------------------------------
    # Projects (Core)
    # ------------------------------------------------------------------

    def get_project(self, project_name_or_id: str) -> Dict:
        p = self._core.get_project(project_name_or_id)
        return {"id": p.id, "name": p.name}

    def list_projects_raw(self) -> List[Dict]:
        """
        Retorna todos os projetos da organização.
        Usa paginação via skip (100 por página) até esgotar os resultados.
        """
        all_projects = []
        skip = 0
        top = 100

        while True:
            batch = self._core.get_projects(
                state_filter="wellFormed", top=top, skip=skip
            )
            if not batch:
                break
            all_projects.extend(batch)
            if len(batch) < top:
                break
            skip += top

        return [{"id": p.id, "name": p.name} for p in all_projects]

    # ------------------------------------------------------------------
    # Graph – Descriptors e Groups
    # ------------------------------------------------------------------

    def get_project_scope_descriptor(self, project_id: str) -> str:
        """Retorna o scopeDescriptor do projeto (necessário para listar grupos)."""
        result = self._graph.get_descriptor(project_id)
        return result.value

    def list_project_groups(self, scope_descriptor: str) -> List[Dict]:
        """Lista todos os grupos no escopo do projeto com paginação automática."""
        groups = []
        continuation_token = None

        while True:
            result = self._graph.list_groups(
                scope_descriptor=scope_descriptor,
                continuation_token=continuation_token,
            )

            if result.graph_groups:
                groups.extend(result.graph_groups)

            ct = result.continuation_token
            if ct:
                continuation_token = ct[0] if isinstance(ct, list) else ct
            else:
                break

        return [
            {
                "descriptor": g.descriptor,
                "principalName": g.principal_name,
                "displayName": g.display_name,
            }
            for g in groups
        ]

    # ------------------------------------------------------------------
    # Security – ACL / ACE
    # ------------------------------------------------------------------

    def query_acl(
        self, namespace_id: str, token: str, descriptor: str
    ) -> Optional[Dict]:
        """
        Retorna a ACL completa do token informado como dict.
        Não filtra por descriptor aqui: o match é feito em _resolve_ace
        para suportar tanto o formato vssgp. quanto o SID nativo.
        """
        result = self._security.query_access_control_lists(
            security_namespace_id=namespace_id,
            token=token,
            include_extended_info=False,
        )
        if not result:
            return None

        acl = result[0]
        aces: Dict = {}
        if acl.aces_dictionary:
            for key, ace in acl.aces_dictionary.items():
                aces[key] = {
                    "descriptor": ace.descriptor,
                    "allow": ace.allow or 0,
                    "deny": ace.deny or 0,
                }

        return {
            "inheritPermissions": acl.inherit_permissions,
            "token": acl.token,
            "acesDictionary": aces,
        }

    def set_ace(
        self,
        namespace_id: str,
        token: str,
        descriptor: str,
        allow_bits: int,
        deny_bits: int,
    ) -> None:
        """Grava (ou substitui) a ACE explícita para o grupo/token informado."""
        sec_descriptor = to_security_descriptor(descriptor)
        container = {
            "token": token,
            "merge": False,
            "accessControlEntries": [
                {"descriptor": sec_descriptor, "allow": allow_bits, "deny": deny_bits}
            ],
        }
        self._security.set_access_control_entries(
            container=container,
            security_namespace_id=namespace_id,
        )

    def remove_ace(self, namespace_id: str, token: str, descriptor: str) -> None:
        """Remove a ACE explícita do grupo/token, fazendo-o voltar para herança."""
        sec_descriptor = to_security_descriptor(descriptor)
        self._security.remove_access_control_entries(
            security_namespace_id=namespace_id,
            token=token,
            descriptors=sec_descriptor,
        )

    def query_full_acl(self, namespace_id: str, token: str) -> Optional[Dict]:
        """
        Retorna a ACL completa do token incluindo TODAS as ACEs (sem filtro por descriptor).
        Usado para varredura de remoção de usuários diretos em repositórios.
        """
        result = self._security.query_access_control_lists(
            security_namespace_id=namespace_id,
            token=token,
            include_extended_info=False,
        )
        if not result:
            return None

        acl = result[0]
        aces: Dict = {}
        if acl.aces_dictionary:
            for key, ace in acl.aces_dictionary.items():
                aces[key] = {
                    "descriptor": ace.descriptor,
                    "allow": ace.allow or 0,
                    "deny": ace.deny or 0,
                }

        return {
            "inheritPermissions": acl.inherit_permissions,
            "token": acl.token,
            "acesDictionary": aces,
        }

    # ------------------------------------------------------------------
    # Git Repositories
    # ------------------------------------------------------------------

    def list_repositories(self, project_id: str) -> List[Dict]:
        """Lista todos os repositórios Git de um projeto."""
        git_client = self._conn.clients_v7_1.get_git_client()
        repos = git_client.get_repositories(project=project_id)
        return [{"id": r.id, "name": r.name} for r in (repos or [])]

    # ------------------------------------------------------------------
    # Identity lookup (HTTP direto — SDK não expõe este endpoint)
    # ------------------------------------------------------------------

    @property
    def _http(self):
        """requests.Session com autenticação Basic para chamadas REST diretas."""
        if self.__http is None:
            import requests
            import base64
            session = requests.Session()
            token = base64.b64encode(f":{self._pat}".encode()).decode()
            session.headers.update({
                "Authorization": f"Basic {token}",
                "Content-Type": "application/json",
            })
            self.__http = session
        return self.__http

    def lookup_identity_display_name(self, descriptor_key: str) -> str:
        """
        Resolve um descriptor_key de ACL (formato 'Microsoft.TeamFoundation.Identity;S-1-9-...')
        para o displayName da identidade via Identity REST API.
        O parâmetro 'descriptors' espera o descriptor completo (inclui o prefixo).
        Retorna string vazia em caso de falha (não-fatal).
        """
        try:
            url = f"https://vssps.dev.azure.com/{self.org}/_apis/identities"
            # Passa o descriptor_key completo — a API aceita o formato Microsoft.TeamFoundation.Identity;SID
            resp = self._http.get(url, params={"descriptors": descriptor_key, "api-version": "7.1"})
            if resp.status_code == 200:
                data = resp.json()
                identities = data.get("value", [])
                if identities:
                    identity = identities[0]
                    return (
                        identity.get("providerDisplayName")
                        or identity.get("customDisplayName")
                        or ""
                    )
        except Exception as exc:
            logger.debug("lookup_identity_display_name falhou para %s: %s", descriptor_key, exc)
        return ""

    def lookup_group_identity_id(self, subject_descriptor: str) -> str:
        """
        Converte um vssgp descriptor (retornado pelo Graph API) para o identity ID (GUID)
        necessário nas APIs de role-based permissions (environments).
        GET https://vssps.dev.azure.com/{org}/_apis/identities?subjectDescriptors={vssgp}&api-version=7.1
        Retorna "" em caso de falha.
        """
        try:
            url = f"https://vssps.dev.azure.com/{self.org}/_apis/identities"
            resp = self._http.get(
                url,
                params={"subjectDescriptors": subject_descriptor, "api-version": "7.1"},
            )
            if resp.status_code == 200:
                data = resp.json()
                identities = data.get("value", [])
                if identities:
                    return identities[0].get("id", "")
        except Exception as exc:
            logger.debug("lookup_group_identity_id falhou para %s: %s", subject_descriptor, exc)
        return ""

    # ------------------------------------------------------------------
    # Pipeline Environments (HTTP direto — SDK v7.1 não cobre este endpoint)
    # ------------------------------------------------------------------

    def list_environments(self, project_id: str) -> List[Dict]:
        """
        Lista os Pipeline Environments do projeto.
        GET /{org}/{project}/_apis/pipelines/environments?api-version=7.1
        Retorna [{"id": int, "name": str}, ...]
        """
        url = f"https://dev.azure.com/{self.org}/{project_id}/_apis/pipelines/environments"
        resp = self._http.get(url, params={"api-version": "7.1"})
        resp.raise_for_status()
        data = resp.json()
        return [{"id": e["id"], "name": e["name"]} for e in data.get("value", [])]

    def get_environment_permissions(self, project_id: str, env_id: int) -> List[Dict]:
        """
        Retorna as role assignments de um environment.
        GET /_apis/pipelines/environments/{envId}/permissions?api-version=7.1-preview
        Retorna lista de {"identity": {"id": str, "displayName": str}, "role": {"name": str}}
        """
        url = (
            f"https://dev.azure.com/{self.org}/{project_id}"
            f"/_apis/pipelines/environments/{env_id}/permissions"
        )
        resp = self._http.get(url, params={"api-version": "7.1-preview"})
        if resp.status_code == 404:
            return []
        resp.raise_for_status()
        data = resp.json()
        # A API pode retornar lista direta ou {"value": [...]}
        if isinstance(data, list):
            return data
        return data.get("value", [])

    def set_environment_permissions(
        self, project_id: str, env_id: int, assignments: List[Dict]
    ) -> None:
        """
        Aplica role assignments a um environment.
        PATCH /_apis/pipelines/environments/{envId}/permissions
        Payload: [{"roleName": "User", "userId": "guid"}, ...]
        """
        url = (
            f"https://dev.azure.com/{self.org}/{project_id}"
            f"/_apis/pipelines/environments/{env_id}/permissions"
        )
        resp = self._http.patch(url, params={"api-version": "7.1-preview"}, json=assignments)
        resp.raise_for_status()

    def remove_environment_permission(
        self, project_id: str, env_id: int, user_id: str
    ) -> None:
        """
        Remove um role assignment de um environment.
        PATCH com roleName=None ou DELETE, dependendo da API.
        Tenta PATCH com payload de remoção; se falhar, tenta DELETE.
        """
        url = (
            f"https://dev.azure.com/{self.org}/{project_id}"
            f"/_apis/pipelines/environments/{env_id}/permissions"
        )
        # Tenta remoção via PATCH (padrão ADO para role-based)
        resp = self._http.patch(
            url,
            params={"api-version": "7.1-preview"},
            json=[{"userId": user_id, "roleName": None}],
        )
        if resp.status_code not in (200, 204):
            # Tenta DELETE como fallback
            del_resp = self._http.delete(
                url,
                params={"api-version": "7.1-preview"},
                json=[{"userId": user_id}],
            )
            del_resp.raise_for_status()
