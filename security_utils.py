"""
Utilitarios para trabalhar com descriptors e ACEs do Azure DevOps Security.

O descriptor retornado pelo Graph API tem formato vssgp.BASE64, onde
BASE64 e o SID do grupo (ex: S-1-9-...) codificado em base64.

As ACLs armazenam ACEs sob duas chaves possiveis:
  1. Microsoft.IdentityModel.Claims.ClaimsIdentity;vssgp.BASE64  (allow=0, deny=0 - sintetica)
  2. Microsoft.TeamFoundation.Identity;S-1-9-...                  (valores reais)

A funcao _resolve_ace prioriza a entrada SID (formato 2) para garantir
que os valores reais de allow/deny sejam lidos corretamente.
"""

import base64
import logging
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)


def decode_vssgp(descriptor: str) -> str:
    """
    Converte um descriptor vssgp.BASE64 para o SID S-1-9-... equivalente.
    Retorna o descriptor original se nao for formato vssgp.
    """
    if not descriptor.startswith("vssgp."):
        return descriptor
    b64 = descriptor[6:]
    # Corrige padding base64
    b64 += "=" * (-len(b64) % 4)
    try:
        return base64.b64decode(b64).decode("utf-8")
    except Exception:
        return descriptor


def to_security_descriptor(descriptor: str) -> str:
    """
    Converte um descriptor vssgp.BASE64 para o formato que a Security API
    aceita em set_access_control_entries e remove_access_control_entries:
      Microsoft.TeamFoundation.Identity;S-1-9-...

    Se o descriptor ja estiver no formato correto, retorna sem alteracao.
    """
    sid = decode_vssgp(descriptor)
    if sid == descriptor:
        # Nao era vssgp ou falhou o decode — retorna como esta
        return descriptor
    return f"Microsoft.TeamFoundation.Identity;{sid}"


def resolve_ace(acl: Optional[Dict], descriptor: str) -> Tuple[str, int, int]:
    """
    Localiza a ACE do grupo na ACL e retorna (mode, allow, deny).

    Estrategia de match (em ordem de prioridade):
      1. Chave contem o SID decodificado do descriptor vssgp (entrada real)
      2. Chave contem o descriptor vssgp diretamente (entrada sintetica)

    Se nenhuma ACE for encontrada -> mode = "inherit".
    Se a ACE tiver allow=0 e deny=0 via match sintetico apenas,
    verifica se existe uma entrada SID real antes de decidir o modo.
    """
    if acl is None:
        return "inherit", 0, 0

    aces: Dict = acl.get("acesDictionary", {})
    if not aces:
        return "inherit", 0, 0

    sid = decode_vssgp(descriptor)
    sid_differs = sid != descriptor  # True quando descriptor e vssgp valido

    # Prioridade 1: match pelo SID decodificado (entrada real com bits corretos)
    if sid_differs:
        for key, ace in aces.items():
            if sid in key:
                return "explicit", ace.get("allow", 0) or 0, ace.get("deny", 0) or 0

    # Prioridade 2: match direto pelo descriptor (pode ser entrada sintetica)
    for key, ace in aces.items():
        if descriptor in key or key in descriptor:
            return "explicit", ace.get("allow", 0) or 0, ace.get("deny", 0) or 0

    return "inherit", 0, 0
