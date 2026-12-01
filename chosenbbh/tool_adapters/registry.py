"""Honest private capability inventory for the research-tool adapters."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version
import shutil


_IMPORT_GROUPS = {
    "web_network": ("subfinder", "nmap", "ffuf", "nuclei", "zap", "burp"),
    "code_binary": ("semgrep", "codeql", "trivy", "aflplusplus"),
    "smart_contract": ("slither", "echidna", "forge"),
    "configuration": ("checkov", "gitleaks"),
    "mobile_binary": ("mobsf",),
}
_UNSUPPORTED = ("ghidra", "frida", "jadx")


def snapshot() -> dict:
    """Describe this server's code path; never infer live target readiness."""
    tools = [
        {
            "name": "chosenbbh owned-web probe", "area": "website_api",
            "status": "PRODUCT_EXECUTION_TESTED",
            "tested_scope": "bounded_same_origin_owned_private_target",
            "binary_present_here": True, "native_execution_supported": True,
            "live_target_testing_ready": True,
            "authorization_scope": "localhost_or_private_ip_only",
            "report_submission_ready": False,
        },
        {
            "name": "chosenbbh independent web proof", "area": "website_api",
            "status": "PRODUCT_EXECUTION_TESTED",
            "tested_scope": "separate_worker_recheck_of_saved_owned_web_signal",
            "binary_present_here": True, "native_execution_supported": True,
            "live_target_testing_ready": True,
            "authorization_scope": "same_active_owned_private_target_only",
            "report_submission_ready": False,
        },
        {
            "name": "chosenbbh offline source security",
            "area": "source_dependency_secret_configuration_cloud_container",
            "status": "PRODUCT_EXECUTION_TESTED",
            "tested_scope": "bounded_read_only_server_source_without_network",
            "binary_present_here": True, "native_execution_supported": True,
            "live_target_testing_ready": False,
            "authorization_scope": "owner_registered_research_folder_only",
            "report_submission_ready": False,
        },
        {
            "name": "chosenbbh independent source proof",
            "area": "source_dependency_secret_configuration_cloud_container",
            "status": "PRODUCT_EXECUTION_TESTED",
            "tested_scope": "separate_worker_rerun_of_saved_source_signals",
            "binary_present_here": True, "native_execution_supported": True,
            "live_target_testing_ready": False,
            "authorization_scope": "same_active_registered_source_folder_only",
            "report_submission_ready": False,
        },
    ]
    for area, names in _IMPORT_GROUPS.items():
        for name in names:
            executable = {
                "aflplusplus": "afl-fuzz", "mobsf": "mobsf",
                "zap": "zap.sh", "burp": "BurpSuitePro",
            }.get(name, name)
            tools.append({
                "name": name, "area": area, "status": "REPORT_IMPORT_TESTED",
                "tested_scope": "offline_report_import_only",
                "binary_present_here": shutil.which(executable) is not None,
                "native_execution_supported": False,
                "live_target_testing_ready": False,
                "report_submission_ready": False,
            })
    for name in _UNSUPPORTED:
        tools.append({
            "name": name, "area": "reverse_mobile", "status": "UNSUPPORTED",
            "tested_scope": "none", "binary_present_here": shutil.which(name) is not None,
            "native_execution_supported": False,
            "live_target_testing_ready": False,
            "report_submission_ready": False,
        })
    try:
        bandit_version = version("bandit")
    except PackageNotFoundError:
        bandit_version = None
    tools.append({
        "name": "bandit", "area": "existing_python_source",
        "status": "LOCAL_EXECUTION_TESTED" if bandit_version is not None else "EXTERNALLY_BLOCKED",
        "tested_scope": "bounded_local_python_source_analysis",
        "binary_present_here": bandit_version is not None,
        "native_execution_supported": bandit_version is not None,
        "live_target_testing_ready": False,
        "report_submission_ready": False,
    })
    return {
        "profile": "research-tool-capability-v1",
        "import_tool_count": sum(len(names) for names in _IMPORT_GROUPS.values()),
        "product_execution_tool_count": 4,
        "native_execution_enabled_for_new_tools": False,
        "model_triage_status": "advisory_only_requires_live_egress_permit",
        "scanner_output_is_validation": False,
        "automatic_submission_enabled_for_imports": False,
        "tools": tools,
    }
