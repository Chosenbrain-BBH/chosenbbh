"""Pure capability inventory for the reviewed campaign planner.

An adapter, installed executable, or report importer is not a campaign runner.
The SQL lexical reviewer and captured-page offline reader have campaign runners.
This module never probes a host or confers target authorization; callers
must supply independently checked installation and attestation evidence, and
execution must still repeat the plan, scope, lease, and tool checks.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
import re

from .scanner_campaign_plan import (
    AvailableArtifact, CampaignPlan, CampaignPlanDenied, ReviewedAuthorization,
    ToolCapability, plan_campaign,
)


_HEX = re.compile(r"[0-9a-f]{64}\Z")
_PHASES = ("web", "domain", "reverse", "source")
_NO_ATTESTATION = "0" * 64
_SURFACES = frozenset({"campaign_runner", "durable_local_worker",
                       "owned_fixture_only", "local_adapter_only",
                       "report_import_only", "unsupported"})


@dataclass(frozen=True)
class RegisteredTool:
    tool_id: str
    kind: str
    version: str
    operations: tuple[str, ...]
    required_artifact_types: tuple[str, ...]
    execution_surface: str
    estimated_requests: int = 0
    requires_install: bool = True
    security_categories: tuple[str, ...] = ()


@dataclass(frozen=True)
class ToolAvailability:
    tool_id: str
    kind: str
    required_artifact_types: tuple[str, ...]
    execution_surface: str
    status: str
    campaign_verified: bool


# Source and reverse artifact types are AvailableArtifact.kind values. A
# "support" artifact means an independently pinned local rules/DB/compiler
# input; the current campaign has no runner for these tools and cannot infer
# its exact ID from a type. Web/domain targets are ReviewedScope values, not
# AvailableArtifact entries. Network entries here have no live campaign runner.
_TOOLS = (
    RegisteredTool("burp", "web", "unknown", ("IMPORT_REPORT",), (),
                   "report_import_only", 1),
    RegisteredTool("captured_web_page", "web", "1",
                   ("INSPECT_CAPTURED_PAGE",), (),
                   "campaign_runner", 0, requires_install=False,
                   security_categories=("client_side_auth",)),
    RegisteredTool("client_side_auth_review", "web", "1",
                   ("HTTP_GET",), (),
                   "campaign_runner", 1, requires_install=False,
                   security_categories=("client_side_auth",)),
    RegisteredTool("ffuf", "web", "2.3.0", ("OWNED_LOOPBACK_CONTENT_PROBE",),
                   (), "owned_fixture_only", 1,
                   security_categories=("content_discovery", "public_exposure")),
    RegisteredTool("nuclei", "web", "3.11.1",
                   ("OWNED_LOOPBACK_TEMPLATE_CHECK",), (),
                   "owned_fixture_only", 1,
                   security_categories=("web_general",)),
    RegisteredTool("zap", "web", "2.17.0", ("OWNED_LOOPBACK_ACTIVE_SCAN",),
                   (), "owned_fixture_only", 1,
                   security_categories=("web_general",)),
    RegisteredTool("nmap", "domain", "7.992", ("OWNED_LOOPBACK_TCP_CONNECT",), (),
                   "owned_fixture_only", 1,
                   security_categories=("network_exposure",)),
    RegisteredTool("subfinder", "domain", "unknown", ("IMPORT_REPORT",), (),
                   "report_import_only", 1),
    RegisteredTool("aflplusplus", "reverse", "unknown", ("IMPORT_REPORT",),
                   ("reverse",), "report_import_only"),
    RegisteredTool("frida", "reverse", "unknown", ("READ_BINARY",),
                   ("reverse",), "unsupported"),
    RegisteredTool("ghidra", "reverse", "unknown", ("READ_BINARY",),
                   ("reverse",), "unsupported"),
    RegisteredTool("jadx", "reverse", "unknown", ("READ_BINARY",),
                   ("reverse",), "unsupported"),
    RegisteredTool("mobsf", "reverse", "unknown", ("IMPORT_REPORT",),
                   ("reverse",), "report_import_only"),
    RegisteredTool("bandit", "source", "unknown", ("READ_ONLY_STATIC_CODE_ANALYSIS",),
                   ("source",), "local_adapter_only",
                   security_categories=("injection", "path_traversal")),
    RegisteredTool("checkov", "source", "3.3.29", ("READ_ONLY_STATIC_CODE_ANALYSIS",),
                   ("source",), "durable_local_worker",
                   security_categories=("misconfiguration", "public_exposure")),
    RegisteredTool("codeql", "source", "unknown", ("IMPORT_REPORT",),
                   ("source",), "report_import_only"),
    RegisteredTool("echidna", "source", "2.3.3", ("EXECUTE_LOCAL_CONTRACT_TESTS",),
                   ("source", "support"), "durable_local_worker",
                   security_categories=("smart_contract",)),
    RegisteredTool("forge", "source", "1.8.5", ("EXECUTE_LOCAL_CONTRACT_TESTS",),
                   ("source", "support"), "durable_local_worker",
                   security_categories=("smart_contract",)),
    RegisteredTool("gitleaks", "source", "8.30.1", ("READ_ONLY_STATIC_CODE_ANALYSIS",),
                   ("source",), "durable_local_worker",
                   security_categories=("secret_exposure",)),
    # This adapter remains tied to the AmCyberWorld source-demo profile. Keep
    # it out of ordinary program planning; the general source_suite below is
    # the reusable job-bound local source lane.
    RegisteredTool("multilang_source", "source", "1",
                   ("READ_ONLY_STATIC_CODE_ANALYSIS",), ("source", "support"),
                   "owned_fixture_only",
                   security_categories=("injection", "path_traversal", "secret_exposure")),
    RegisteredTool("semgrep", "source", "1.181.0", ("READ_ONLY_STATIC_CODE_ANALYSIS",),
                   ("source",), "durable_local_worker",
                   security_categories=("injection", "path_traversal", "secret_exposure")),
    RegisteredTool("slither", "source", "0.11.6", ("READ_ONLY_STATIC_CODE_ANALYSIS",),
                   ("source", "support"), "durable_local_worker",
                   security_categories=("smart_contract",)),
    RegisteredTool("source_suite", "source", "2",
                   ("READ_ONLY_STATIC_CODE_ANALYSIS",), ("source", "support"),
                   "durable_local_worker",
                   security_categories=("injection", "path_traversal", "secret_exposure")),
    RegisteredTool("sql_lexical_review", "source", "2",
                   ("READ_ONLY_STATIC_CODE_ANALYSIS",), ("source",),
                   "durable_local_worker", requires_install=False,
                   security_categories=("sql_injection",)),
    RegisteredTool("trivy", "source", "0.76.0", ("READ_ONLY_STATIC_CODE_ANALYSIS",),
                   ("source", "support"), "durable_local_worker",
                   security_categories=("dependency", "misconfiguration", "secret_exposure")),
)

assert len({item.tool_id for item in _TOOLS}) == len(_TOOLS)
assert all(item.execution_surface in _SURFACES for item in _TOOLS)
assert list(_TOOLS) == sorted(_TOOLS, key=lambda item: (_PHASES.index(item.kind), item.tool_id))


def registered_tools() -> tuple[RegisteredTool, ...]:
    """Return the fixed code-owned inventory, ordered by campaign phase."""
    return _TOOLS


def _evidence(trusted_attestations: Mapping[str, str] | None,
              installed_tools: Iterable[str] | None
              ) -> tuple[dict[str, str], frozenset[str] | None]:
    names = {item.tool_id for item in _TOOLS}
    if trusted_attestations is None:
        attestations: dict[str, str] = {}
    elif (not isinstance(trusted_attestations, Mapping)
          or any(type(name) is not str or name not in names
                 or type(digest) is not str or _HEX.fullmatch(digest) is None
                 for name, digest in trusted_attestations.items())):
        raise CampaignPlanDenied("Unknown or malformed tool attestation")
    else:
        attestations = dict(trusted_attestations)
    if installed_tools is None:
        installed = None
    elif (isinstance(installed_tools, (str, bytes))
          or not isinstance(installed_tools, Iterable)):
        raise CampaignPlanDenied("Verified installation inventory required")
    else:
        try:
            installed = frozenset(installed_tools)
        except (TypeError, ValueError) as exc:
            raise CampaignPlanDenied("Verified installation inventory required") from exc
        if any(type(name) is not str or name not in names for name in installed):
            raise CampaignPlanDenied("Unknown installed tool")
    return attestations, installed


def tool_availability(*, trusted_attestations: Mapping[str, str] | None = None,
                      installed_tools: Iterable[str] | None = None
                      ) -> tuple[ToolAvailability, ...]:
    """Classify external evidence without probing or authorizing a scanner.

    ``installed_tools`` is an independently checked *complete* host inventory.
    Omit it when installation is unknown; absence from a supplied inventory is
    then reported as uninstalled. A trusted attestation is still rechecked at
    execution, and only campaign-wired offline runners can be plan-eligible.
    """
    attestations, installed = _evidence(trusted_attestations, installed_tools)
    rows = []
    for item in _TOOLS:
        if item.execution_surface == "unsupported":
            status = "unsupported"
        elif item.execution_surface == "report_import_only":
            status = "report_import_only"
        elif item.requires_install and installed is None:
            status = "installation_unknown"
        elif item.requires_install and item.tool_id not in installed:
            status = "uninstalled"
        elif (item.execution_surface == "campaign_runner"
              or item.execution_surface == "durable_local_worker"
                 and not item.requires_install):
            status = ("ready_for_planning" if item.tool_id in attestations
                      else "attestation_missing")
        elif item.execution_surface == "owned_fixture_only":
            status = "owned_fixture_only"
        else:
            status = "not_campaign_integrated"
        rows.append(ToolAvailability(item.tool_id, item.kind,
            item.required_artifact_types, item.execution_surface, status,
            status == "ready_for_planning"))
    return tuple(rows)


def capabilities_for_plan(*, trusted_attestations: Mapping[str, str] | None = None,
                          installed_tools: Iterable[str] | None = None
                          ) -> tuple[ToolCapability, ...]:
    """Translate inventory to planner inputs; unintegrated tools stay held."""
    attestations, installed = _evidence(trusted_attestations, installed_tools)
    available = {row.tool_id: row for row in tool_availability(
        trusted_attestations=attestations, installed_tools=installed)}
    return tuple(ToolCapability(
        item.tool_id, item.kind, item.version,
        attestations.get(item.tool_id, _NO_ATTESTATION),
        available[item.tool_id].campaign_verified, item.operations,
        item.estimated_requests, security_categories=item.security_categories,
    ) for item in _TOOLS)


def plan_registered_campaign(
    authorization: ReviewedAuthorization,
    artifacts: tuple[AvailableArtifact, ...], *,
    trusted_attestations: Mapping[str, str] | None = None,
    installed_tools: Iterable[str] | None = None,
    security_focus: object | None = None,
    now: datetime | None = None,
) -> CampaignPlan:
    """Apply the fixed inventory to independently reviewed scopes and artifacts.

    The resulting planning eligibility is not execution authority. The caller
    must supply authoritative revalidation, stage admission, an exact runner,
    and the current tool attestation to the execution boundary.
    """
    capabilities = capabilities_for_plan(
        trusted_attestations=trusted_attestations,
        installed_tools=installed_tools)
    plan = plan_campaign(authorization, capabilities, artifacts,
                         security_focus=security_focus, now=now)
    if len(plan.stages) > 64:
        raise CampaignPlanDenied("Campaign exceeds bounded stage count")
    return plan
