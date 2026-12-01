"""Deterministic research coordination; no model, network or target-code execution."""
from .policy import PolicyDenied
from .research import scan_repository
from .investigation_plan import plan

# Re-export for existing fixed provider-profile consumers.
from .research_requirements import REQUIREMENTS, requirements

VERSION = "local-evidence-gate-v3"


def evaluate_observation(result, finding):
    """Validate provenance only. A static warning does not establish exploitability."""
    if finding.get("status") != "suspected":
        raise ValueError("Static scanner cannot establish vulnerability validation")
    digest = finding.get("source_sha256", "")
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("Invalid source evidence digest")
    if result.get("source_manifest", {}).get(finding.get("component")) != digest:
        raise ValueError("Observation differs from source inventory")
    missing = requirements(finding.get("rule_id"))
    return {
        "method": "static_observation_integrity",
        "engine_version": VERSION,
        "source_integrity": "matches_snapshot_manifest",
        "vulnerability_status": "insufficient_evidence",
        "validation_performed": False,
        "missing_evidence": list(missing),
        "stop_reason": "no_approved_safe_runtime_validator",
        "permitted_methods": ["local_static_analysis"],
        "next_action": "review_context_and_authorize_an_appropriate_safe_validation_method",
        "severity_assessment": "not_established",
        "model_used": None,
    }


class ResearchDirector:
    def inspect_go(self, grant, owner_id, program_id, *, cancellation_check=None,memory_lookup=None,reasoner=None):
        """Review authorized Go syntax/configuration without a runtime verdict."""
        from .go_inventory import inventory_repository
        result = inventory_repository(grant, owner_id, program_id,
            cancellation_check=cancellation_check,security_review=True)
        def checkpoint():
            grant.require(owner_id,program_id)
            if cancellation_check:cancellation_check()
        return self.coordinate_go(result,checkpoint=checkpoint,memory_lookup=memory_lookup,reasoner=reasoner)

    def coordinate_go(self, result, *, checkpoint, memory_lookup=None, reasoner=None):
        """Shared evidence planning for a trusted, already authorized inventory."""
        if not callable(checkpoint):raise ValueError('Live source authority checkpoint required')
        cancellation_check=checkpoint
        if cancellation_check:
            cancellation_check()
        findings=[dict(finding,validation=evaluate_observation(result,finding)) for finding in result['findings']]
        for finding in findings:
            if memory_lookup is not None:
                finding['research_memory']=memory_lookup(result,finding)
            finding['research_plan']=plan(finding)
            if cancellation_check:cancellation_check()
        reasoning_stage={'stage':'advisory_reasoning','status':'not_configured'}
        if reasoner is not None:
            assessments=reasoner.assess(result,findings,checkpoint=checkpoint)
            checkpoint()
            if len(assessments)!=len(findings):raise ValueError('Go reasoning must preserve observations')
            findings=[dict(finding,model_assessment=assessment) for finding,assessment in zip(findings,assessments)]
            reasoning_stage['status']='completed' if findings else 'no_new_observations'
        return dict(result, findings=findings,director_version='go-security-coordination-v1',
            research_stages=[
                {'stage': 'authorized_source_inventory', 'status': 'completed'},
                {'stage': 'go_syntax_inventory', 'status': 'completed'
                    if result['all_files_parsed_without_syntax_errors'] else 'partial'},
                {'stage': 'security_analysis', 'status': 'limited_completed'
                    if result['security_review_complete'] else 'partial'},
                reasoning_stage,
                {'stage': 'vulnerability_validation', 'status': 'not_performed'},
                {'stage': 'reporting', 'status': 'not_eligible'},
            ])

    def run(self, grant, owner_id, program_id, *, cancellation_check=None, prior_result=None,
            scanner=scan_repository, reasoner=None, memory_lookup=None):
        grant.require(owner_id, program_id)
        if cancellation_check:
            cancellation_check()
        # A gate revision must reevaluate evidence rather than reuse old decisions.
        if prior_result and prior_result.get("director_version") != VERSION:
            prior_result = None
        result = scanner(grant, owner_id, program_id, cancellation_check=cancellation_check, prior_result=prior_result)
        if (result.get("owner_id"), result.get("program_id"), result.get("policy_reference")) != (
            owner_id, program_id, grant.policy_reference):
            raise PolicyDenied("Research result exceeds its authorization boundary")
        if result.get("scan_outcome") not in {"scanned", "unchanged"}:
            raise ValueError("Unknown research outcome")
        findings = []
        for finding in result.get("findings", []):
            if cancellation_check:
                cancellation_check()
            findings.append(dict(finding, validation=evaluate_observation(result, finding)))
            if memory_lookup is not None:
                findings[-1]['research_memory'] = memory_lookup(result, finding)
                if cancellation_check:
                    cancellation_check()
            findings[-1]['research_plan'] = plan(findings[-1])
        grant.require(owner_id, program_id)
        if cancellation_check:
            cancellation_check()
        reasoning_stage = {"stage": "advisory_reasoning", "status": "not_configured"}
        if reasoner is not None:
            def checkpoint():
                grant.require(owner_id, program_id)
                if cancellation_check:
                    cancellation_check()
            assessments = reasoner.assess(result, findings, checkpoint=checkpoint)
            checkpoint()
            if len(assessments) != len(findings):
                raise ValueError("Reasoning must preserve every observation")
            findings = [dict(finding, model_assessment=assessment)
                for finding, assessment in zip(findings, assessments)]
            reasoning_stage["status"] = "completed" if findings else "no_new_observations"
        asset_inventory = result.get('asset_intelligence')
        inventory_status = ('not_configured' if not isinstance(asset_inventory, dict)
            else 'completed' if asset_inventory.get('syntax_inventory_complete') is True else 'partial')
        return dict(result, findings=findings, director_version=VERSION, research_stages=[
            {"stage": "authorized_source_inventory", "status": "completed"},
            {'stage': 'source_import_inventory', 'status': inventory_status},
            {'stage': 'source_asset_changes', 'status': 'compared'
                if result.get('asset_changes', {}).get('status') == 'compared' else 'baseline_unavailable'},
            {'stage': 'declared_dependencies', 'status': 'not_configured'
                if 'declared_dependencies' not in result else 'completed'
                if result['declared_dependencies'].get('declarations_complete') is True else 'partial'},
            {'stage': 'declared_dependency_changes', 'status': 'compared'
                if result.get('declared_dependency_changes', {}).get('status') == 'compared' else 'baseline_unavailable'},
            {"stage": "static_research", "status": "completed" if result["scan_outcome"] == "scanned" else "reused_unchanged"},
            {"stage": "evidence_integrity", "status": "completed" if findings else "no_new_observations"},
            {'stage': 'local_research_memory', 'status': 'not_configured' if memory_lookup is None
                else 'completed' if findings else 'no_new_observations'},
            reasoning_stage,
            {"stage": "vulnerability_validation", "status": "blocked" if findings else "no_new_candidates"},
            {"stage": "reporting", "status": "not_eligible"},
        ])
