"""Bounded plain-text projection of a reviewed controlled report, never submission."""
import hashlib
import unicodedata

VERSION = 'controlled-report-document-v1'


def display_text(value):
    """Bounded literal prose without display-control or bidi formatting characters."""
    if not isinstance(value, str) or not 1 <= len(value) <= 10000:
        raise ValueError('Report document field unavailable or oversized')
    return ''.join(c if c == '\n' or not unicodedata.category(c).startswith('C')
        else ' ' for c in value)


def render(payload, *, report_id, revision, latest_revision, evidence_current, payload_sha256):
    # Plain text has no remote resources or executable formatting. Replace control
    # and bidi formatting characters so stored human prose cannot hide the banner.
    text = display_text

    state = 'current_reviewed_revision' if evidence_current else 'review_required'
    if revision != latest_revision:
        state = 'historical_revision'
    lines = ['PRIVATE REPORT DRAFT — NOT SUBMITTED',
        'This document does not authorize testing or submission. No reward is established.',
        'Revision state: ' + state,
        'Latest reviewed evidence current: ' + str(evidence_current).lower(),
        'Report: ' + text(report_id), f'Revision: {revision}; latest revision: {latest_revision}',
        'Reviewed payload SHA-256: ' + payload_sha256]
    if state != 'current_reviewed_revision':
        lines.append('Historical evidence only; review the latest finding before using this draft.')
    for heading, key in [('Title', 'title'), ('Vulnerability category', 'category'),
            ('Affected asset', 'asset'), ('Severity (human contextual assessment)', 'severity'),
            ('Severity rationale (human assessment)', 'severity_rationale'),
            ('Technical observations', 'technical_explanation'),
            ('Root-cause limits', 'root_cause')]:
        lines.extend(['', heading, text(payload[key])])
    evidence = payload['supporting_evidence']
    lines.extend(['', 'Reproduction conditions',
        'Two separately controlled test accounts with distinct synthetic private record markers.',
        'Use only the exact approved URLs and GET method under the recorded program policy.',
        'Controlled account references: ' + ', '.join(text(v) for v in evidence['controlled_accounts']),
        'Verified reproduction steps'])
    for index, step in enumerate(payload['reproduction_steps'], 1):
        lines.append(f'{index}. ' + text(step))
    lines.extend(['', 'Supporting evidence (minimized; no raw responses or credentials)',
        'Observed outcome: ' + text(evidence['outcome']),
        'Evidence SHA-256: ' + text(payload['evidence_sha256'])])
    for observation in evidence['observations']:
        lines.append(text(observation['step']) + ': HTTP ' + str(observation['status'])
            + '; synthetic marker observed: ' + str(observation['expected_marker_present']).lower()
            + '; response bytes: ' + str(observation['response_bytes'])
            + '; response SHA-256: ' + text(observation['response_sha256']))
    for heading, key in [('Demonstrated impact', 'demonstrated_impact'),
            ('Impact assessment (human interpretation)', 'human_impact_assessment'),
            ('Impact limitations', 'impact_limitations'), ('Recommended remediation', 'remediation'),
            ('Program', 'program_id')]:
        lines.extend(['', heading, text(payload[key])])
    lines.extend(['Policy reference: ' + text(payload['program_details']['policy_reference']),
        'Expected isolation reference: ' + text(payload['program_details']['expected_isolation_reference']),
        '', 'Provenance', 'Finding: ' + text(payload['finding_id']),
        'Observation: ' + text(payload['evidence_reference']), 'Human review: ' + text(payload['review_id']),
        '', 'Submission status: private draft; submission authorization: false.'])
    content = '\n'.join(lines) + '\n'
    if len(content.encode('utf-8')) > 131072:
        raise ValueError('Report document exceeds size limit')
    return {'profile':VERSION, 'media_type':'text/plain; charset=utf-8', 'report_id':report_id,
        'revision':revision, 'latest_revision':latest_revision, 'revision_state':state,
        'latest_reviewed_evidence_current':evidence_current, 'payload_sha256':payload_sha256,
        'document_sha256':hashlib.sha256(content.encode('utf-8')).hexdigest(),
        'submission_status':'draft', 'submission_authorized':False, 'content':content}
