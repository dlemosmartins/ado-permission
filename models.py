from dataclasses import dataclass, field
from typing import Optional, List


@dataclass
class BaselineEntry:
    namespace_id: str
    namespace_name: str
    token_template: str
    mode: str          # "inherit" | "explicit"
    allow: int
    deny: int


@dataclass
class SummaryRow:
    project_name: str
    project_id: str
    group_name: str
    group_found: bool
    is_drift: bool
    status: str           # OK | DRIFT | GROUP_NOT_FOUND | ERROR | AUDIT_ONLY
    planned_action: str   # NONE | REMOVE_EXPLICIT_ACE | SET_EXPLICIT_ACE | AUDIT_ONLY


@dataclass
class DetailRow:
    project_name: str
    project_id: str
    group_name: str
    namespace_name: str
    namespace_id: str
    token: str
    baseline_mode: str
    baseline_allow: int
    baseline_deny: int
    actual_mode: str      # "inherit" | "explicit" | "not_found"
    actual_allow: int
    actual_deny: int
    is_drift: bool
    remediation_action: str
    applied: bool = False
    error: Optional[str] = None


# ── Git Repository direct-user ACE rows ──────────────────────────────────────

@dataclass
class RepoAceRow:
    project_name: str
    project_id: str
    repo_id: str
    repo_name: str
    token: str
    descriptor_key: str
    display_name: str
    is_group: bool
    is_build_service: bool
    is_default_team: bool
    remediation_action: str   # "REMOVE_DIRECT_USER_ACE" | "NONE"
    applied: bool = False
    error: Optional[str] = None


# ── Environment ACL-based permission rows ─────────────────────────────────────

@dataclass
class EnvAceRow:
    project_name: str
    project_id: str
    env_id: int
    env_name: str
    group_name: str
    descriptor_key: str
    baseline_mode: str
    baseline_allow: int
    baseline_deny: int
    actual_mode: str    # "inherit" | "explicit" | "not_found"
    actual_allow: int
    actual_deny: int
    is_drift: bool
    remediation_action: str   # "REMOVE_EXPLICIT_ACE" | "SET_EXPLICIT_ACE" | "NONE" | "AUDIT_ONLY"
    applied: bool = False
    error: Optional[str] = None


@dataclass
class EnvSummaryRow:
    project_name: str
    project_id: str
    env_id: int
    env_name: str
    is_drift: bool
    status: str         # OK | DRIFT | ERROR | REMEDIATED
    planned_action: str  # NONE | REMOVE_EXPLICIT_ACE | SET_EXPLICIT_ACE
