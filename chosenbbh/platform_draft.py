"""Platform-oriented narrative drafts; no wire request, external IDs or submission."""
import hashlib
import json
from .report_document import display_text, render

VERSION = 'controlled-platform-draft-v1'
GUIDANCE_CHECKED_ON = '2026-10-09'
GUIDANCE = {
    'hackerone': 'https://docs.hackerone.com/en/articles/8473994-submitting-reports',
    'bugcrowd': 'https://docs.bugcrowd.com/researchers/reporting-managing-submissions/reporting-a-bug/',
    'intigriti': 'https://kb.intigriti.com/en/articles/5379086-how-to-write-and-submit-a-good-report',
    'yeswehack': 'https://helpcenter.yeswehack.io/en/articles/483263-report-template',
}
REVIEW = {
    'hackerone': ['program_and_team_handle', 'structured_asset_selection', 'weakness_selection',
        'program_severity_and_custom_fields', 'program_report_template'],
    'bugcrowd': ['program_and_target_selection', 'vrt_classification_and_priority',
        'program_description_template', 'program_terms_confirmation'],
    'intigriti': ['program_and_asset_selection', 'vulnerability_type_selection',
        'program_cvss_or_manual_severity', 'program_custom_fields_and_template'],
    'yeswehack': ['program_and_scope_metadata', 'bug_type_and_report_metadata',
        'cvss_metrics_and_platform_title', 'program_bug_description_template',
        'account_identity_and_submission_eligibility'],
}


def build(payload, *, platform, **context):
    if not isinstance(platform, str) or platform not in GUIDANCE:
        raise ValueError('Unsupported platform draft format')
    baseline = render(payload, **context)
    text = display_text
    evidence = payload['supporting_evidence']
    banner = '\n'.join(['PRIVATE REPORT DRAFT — NOT SUBMITTED',
        'Narrative fields only. Platform metadata and program-specific requirements need review.',
        'Revision state: ' + baseline['revision_state'],
        f"Report: {baseline['report_id']}; revision: {baseline['revision']}",
        'Reviewed payload SHA-256: ' + baseline['payload_sha256']])
    if baseline['revision_state'] != 'current_reviewed_revision':
        banner += '\nHistorical evidence only; review the latest finding before using this draft.'

    def section(label, value):
        return label + '\n' + text(value)

    overview = '\n\n'.join([
        section('Technical observation', payload['technical_explanation']),
        section('Category', payload['category']), section('Affected endpoint', payload['asset']),
        section('Root-cause limits', payload['root_cause']),
        section('Human contextual severity', payload['severity']),
        section('Human severity rationale', payload['severity_rationale'])])
    conditions = ('Two controlled accounts with distinct synthetic private-record markers.\n'
        'Only the exact approved URLs and GET method were tested.\n'
        'Controlled account references: ' + ', '.join(text(v) for v in evidence['controlled_accounts']))
    steps = '\n'.join(f'{index}. ' + text(step)
        for index, step in enumerate(payload['reproduction_steps'], 1))
    proof = '\n'.join([section('Observed outcome', evidence['outcome']),
        'Evidence SHA-256: ' + text(payload['evidence_sha256']),
        'Observation reference: ' + text(payload['evidence_reference']),
        'No raw response bodies, credentials or synthetic marker values are retained.'] + [
        text(o['step']) + f"; HTTP {o['status']}; marker observed: {str(o['expected_marker_present']).lower()}"
        + f"; response bytes: {o['response_bytes']}; SHA-256: " + text(o['response_sha256'])
        for o in evidence['observations']])
    impact = '\n\n'.join([
        section('Demonstrated impact', payload['demonstrated_impact']),
        section('Human impact interpretation', payload['human_impact_assessment']),
        section('Impact limitations', payload['impact_limitations'])])
    remediation = section('Recommended remediation', payload['remediation'])
    program = '\n'.join([section('Local program reference', payload['program_id']),
        section('Policy reference', payload['program_details']['policy_reference']),
        section('Expected isolation reference', payload['program_details']['expected_isolation_reference']),
        'Finding reference: ' + text(payload['finding_id']), 'Human review: ' + text(payload['review_id'])])

    def narrative(*parts):
        return '\n\n'.join([banner, *parts])

    if platform == 'hackerone':
        fields = [('title', 'Title', text(payload['title'])),
            ('vulnerability_information', 'Vulnerability information', narrative(overview,
                'Reproduction conditions\n' + conditions, 'Steps to reproduce\n' + steps,
                'Supporting evidence\n' + proof, remediation, program)),
            ('impact', 'Impact', narrative(impact))]
    elif platform == 'bugcrowd':
        fields = [('summary_title', 'Summary Title', text(payload['title'])),
            ('url_location', 'URL/Location of vulnerability', text(payload['asset'])),
            ('description', 'Description', narrative('Overview\n' + overview,
                'Walkthrough and POC\n' + conditions + '\n' + steps,
                'Vulnerability Evidence\n' + proof, 'Demonstrated Impact\n' + impact, remediation, program))]
    elif platform == 'intigriti':
        fields = [('submission_title', 'Submission Title', text(payload['title'])),
            ('endpoint', 'Endpoint', text(payload['asset'])),
            ('details', 'Details', narrative(overview, 'Reproduction conditions\n' + conditions,
                'Steps to reproduce\n' + steps, 'Proof of concept\n' + proof, program)),
            ('impact', 'Impact', narrative(impact)),
            ('recommended_solution', 'Recommended solution', narrative(remediation))]
    else:
        fields = [('local_title_suggestion', 'Local title suggestion', text(payload['title'])),
            ('bug_description', 'Bug description', narrative('Summary\n' + overview,
                'Reproduction steps\n' + conditions + '\n' + steps, 'Proof of Concept\n' + proof,
                'Impact\n' + impact, remediation, program))]
    if platform == 'bugcrowd' and len(fields[-1][2]) > 25000:
        raise ValueError('Bugcrowd description exceeds documented character limit')
    result = {key:baseline[key] for key in ('report_id', 'revision', 'latest_revision', 'revision_state',
        'latest_reviewed_evidence_current', 'payload_sha256', 'submission_status', 'submission_authorized')}
    result.update(profile=VERSION, platform=platform, field_media_type='text/plain; charset=utf-8',
        representation='narrative_form_fields', platform_form_ready=False, wire_payload=False,
        platform_metadata=None, platform_severity=None, source_document_sha256=baseline['document_sha256'],
        guidance_reference=GUIDANCE[platform], guidance_checked_on=GUIDANCE_CHECKED_ON,
        fields=[{'name':name, 'label':label, 'value':value} for name,label,value in fields],
        review_requirements=(['latest_evidence_context_review']
            if baseline['revision_state'] != 'current_reviewed_revision' else [])
            + ['platform_account_and_program_permission', *REVIEW[platform],
                'latest_duplicate_and_policy_review', 'permitted_delivery_and_owner_submission_approval'])
    encoded = json.dumps(result, sort_keys=True, ensure_ascii=False).encode('utf-8')
    if len(encoded) > 131072:
        raise ValueError('Platform draft exceeds size limit')
    result['draft_sha256'] = hashlib.sha256(encoded).hexdigest()
    return result
