"""Strict SemVer precedence for selected OSV metadata, never installed truth."""
import re

_NUMBER = r'(?:0|[1-9][0-9]{0,15})'
_IDENT = r'[0-9A-Za-z-]{1,100}(?:\.[0-9A-Za-z-]{1,100})*'
_VERSION = re.compile(rf'({_NUMBER})\.({_NUMBER})\.({_NUMBER})(?:-({_IDENT}))?(?:\+({_IDENT}))?')


def version(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 200:
        raise ValueError('Bounded SemVer required')
    match = _VERSION.fullmatch(value)
    if match is None:
        raise ValueError('Strict SemVer required')
    identifiers = []
    if match[4] is not None:
        for identifier in match[4].split('.'):
            if identifier.isdigit():
                if len(identifier)>1 and identifier.startswith('0'):
                    raise ValueError('Numeric prerelease cannot have leading zeros')
                identifiers.append((0,int(identifier)))
            else:
                identifiers.append((1,identifier))
    return tuple(int(match[i]) for i in (1,2,3)), (1,()) if match[4] is None else (0,tuple(identifiers))


def normalize_version(value):
    version(value)
    return value


def context(package, declared_version):
    if not isinstance(package,dict) or package.get('ecosystem')!='npm':
        raise ValueError('Normalized npm metadata required')
    versions,ranges,omitted=package.get('versions'),package.get('ranges'),package.get('unsupported_ranges')
    if (not isinstance(versions,list) or len(versions)>1000 or not isinstance(ranges,list)
            or len(ranges)>100 or type(omitted) is not int or not 0<=omitted<=100):
        raise ValueError('Bounded npm metadata required')
    listed={normalize_version(value) for value in versions}
    matches=isinstance(declared_version,str) and declared_version in listed
    try:
        target=version(declared_version)
    except ValueError:
        target=None
    unknown=bool(omitted) or not (versions or ranges)
    for interval in ranges:
        if not isinstance(interval,dict) or interval.get('type') not in ('SEMVER','ECOSYSTEM'):
            raise ValueError('Normalized npm range required')
        events=interval.get('events')
        if not isinstance(events,list) or not 1<=len(events)<=100:
            raise ValueError('Bounded npm events required')
        transitions,limits,kinds={},[],set()
        for event in events:
            if not isinstance(event,dict) or len(event)!=1:
                raise ValueError('Single npm event required')
            kind,value=next(iter(event.items()))
            if kind not in ('introduced','fixed','last_affected','limit'):
                raise ValueError('Supported npm event required')
            kinds.add(kind)
            if kind=='limit':
                limits.append(None if value=='*' else version(value));continue
            key=(0,version('0.0.0')) if kind=='introduced' and value=='0' else (1,version(value))
            transitions.setdefault(key,set()).add(kind)
        if 'introduced' not in kinds or {'fixed','last_affected'}<=kinds:
            raise ValueError('Unsupported npm event combination')
        if target is None:
            continue
        if limits and not any(limit is None or target<limit for limit in limits):
            continue
        if any(len(actions)!=1 for actions in transitions.values()):
            unknown=True;continue
        affected=False
        for (rank,boundary),actions in sorted(transitions.items()):
            kind=next(iter(actions))
            if rank==0 or (target>boundary if kind=='last_affected' else target>=boundary):
                affected=kind=='introduced'
        matches=matches or affected
    return 'unknown' if target is None else 'candidate' if matches else 'unknown' if unknown else 'not_listed_in_selected_metadata'
