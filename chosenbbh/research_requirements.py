"""Fixed static evidence prerequisites and questions; no validation authority."""
# Rule-specific evidence prerequisites, not keyword-based severity assignments.
REQUIREMENTS = {
    'GO-EXEC-CONTROL':('command_api_resolution','untrusted_executable_or_arguments',
        'reachable_execution_path','command_execution_configuration','demonstrated_command_impact'),
    'GO-TLS-VERIFY':('tls_type_and_boolean_resolution','tls_client_usage',
        'effective_peer_verification','attacker_controlled_peer','demonstrated_security_impact'),
    "B602": ("untrusted_input_reaches_shell", "reachable_execution_path", "demonstrated_command_impact"),
    "B603": ("untrusted_executable_or_arguments", "reachable_execution_path", "demonstrated_command_impact"),
    "B307": ("untrusted_input_reaches_eval", "reachable_execution_path", "demonstrated_execution_impact"),
    "B506": ("unsafe_loader_configuration", "untrusted_document_reaches_loader", "demonstrated_execution_impact"),
    "B608": ("untrusted_input_reaches_query", "database_execution_context", "demonstrated_query_impact"),
    "B105": ("credential_usage_context", "nonsecret_redacted_exposure_evidence", "demonstrated_security_impact"),
    "B106": ("credential_usage_context", "nonsecret_redacted_exposure_evidence", "demonstrated_security_impact"),
    "B107": ("credential_usage_context", "nonsecret_redacted_exposure_evidence", "demonstrated_security_impact"),
}


DEFAULT_REQUIREMENTS = ('context_specific_reachability', 'reproduction_conditions', 'demonstrated_security_impact')
QUESTIONS = {
    'command_api_resolution':'Does the imported selector resolve to os/exec.Command or CommandContext rather than a shadowed or replaced symbol?',
    'command_execution_configuration':'Is the constructed command started, with which executable, arguments, environment and working directory; is a shell explicitly invoked?',
    'tls_type_and_boolean_resolution':'Does the imported type resolve to crypto/tls.Config, with the true token retaining its built-in meaning?',
    'tls_client_usage':'Which reachable TLS client actually uses this configuration outside a controlled test?',
    'effective_peer_verification':'Do custom verification callbacks correctly validate the certificate chain and hostname, including required resumed connections?',
    'attacker_controlled_peer':'Can an unauthorized actor control a peer accepted by that client under permitted reproduction conditions?',
    'untrusted_input_reaches_shell': 'Can input controlled by an unauthorized actor reach the shell command?',
    'untrusted_executable_or_arguments': 'Can an unauthorized actor control the executable or its arguments?',
    'untrusted_input_reaches_eval': 'Can input controlled by an unauthorized actor reach evaluated code?',
    'reachable_execution_path': 'Under which documented conditions can the flagged execution path run?',
    'demonstrated_command_impact': 'What permitted evidence would establish command execution and its security impact?',
    'demonstrated_execution_impact': 'What permitted evidence would establish code execution and its security impact?',
    'unsafe_loader_configuration': 'Which loader configuration is actually used, and does it allow unsafe object construction?',
    'untrusted_document_reaches_loader': 'Can a document controlled by an unauthorized actor reach that loader?',
    'untrusted_input_reaches_query': 'Can input controlled by an unauthorized actor affect the executed query?',
    'database_execution_context': 'Which database API, parameter binding and account permissions apply?',
    'demonstrated_query_impact': 'What permitted evidence would establish an effect on database access or query behavior?',
    'credential_usage_context': 'Is the flagged value actually used as a credential, and what access would it grant?',
    'nonsecret_redacted_exposure_evidence': 'What redacted evidence establishes credential exposure without retaining its value?',
    'context_specific_reachability': 'Under which documented conditions is the flagged behavior reachable?',
    'reproduction_conditions': 'Which controlled accounts, configuration and inputs would a permitted reproduction require?',
    'demonstrated_security_impact': 'What permitted evidence would establish an actual security impact?',
}


def requirements(rule):
    return REQUIREMENTS.get(rule, DEFAULT_REQUIREMENTS) if isinstance(rule, str) else DEFAULT_REQUIREMENTS


def review_questions(rule):
    return [{'requirement': item, 'status': 'unverified', 'question': QUESTIONS[item]}
        for item in requirements(rule)]
