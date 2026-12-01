"""Bounded lexical TLS configuration observations; no type or runtime verdict."""
import hashlib
import json
import re

PROFILE='go-tls-configuration-review-v1'
RULE='GO-TLS-VERIFY'
REFERENCE='https://pkg.go.dev/crypto/tls#Config'


def unwrap_parentheses(node, cancellation_check=None):
    """Discard only bounded grouping syntax, never evaluate an expression."""
    depth=0
    while node is not None and node.type=='parenthesized_expression':
        depth+=1
        if cancellation_check:cancellation_check()
        if depth>32:raise ValueError('Go parenthesis review allowance exceeded')
        children=[child for child in node.named_children if child.type!='comment']
        if len(children)!=1:return node
        node=children[0]
    return node


class TLSReview:
    def __init__(self,content,path,digest,cancellation_check=None):
        self.content=content;self.path=path;self.digest=digest
        self.imports={};self.candidates=[];self.cancellation_check=cancellation_check
        self.bindings=[];self.package_bindings=set()

    def declaration(self,node):
        """Bound lexical shadows, without claiming compiler/type resolution."""
        if node.type in ('var_spec','const_spec','type_spec','function_declaration'):
            names=node.children_by_field_name('name')
        elif node.type in ('parameter_declaration','variadic_parameter_declaration'):
            names=node.children_by_field_name('name')
        elif node.type in ('short_var_declaration','range_clause','receive_statement'):
            left=node.child_by_field_name('left');names=left.named_children if left else []
        elif node.type=='type_switch_statement':
            alias=node.child_by_field_name('alias');names=alias.named_children if alias else []
        else:return
        symbols=({self.symbol(n) for n in names}-{None,'_'}) & (set(self.imports)|{'true','false','nil'})
        if not symbols:return
        scope=node if node.type=='type_switch_statement' else node.parent;depth=0
        while scope is not None:
            depth+=1
            if depth>128:raise ValueError('Go declaration context depth exceeded')
            if depth%32==0 and self.cancellation_check:self.cancellation_check()
            if scope.type in ('source_file','block','if_statement','for_statement',
                    'expression_switch_statement','type_switch_statement','select_statement',
                    'communication_case','expression_case','type_case','default_case',
                    'function_declaration','method_declaration','func_literal'):break
            scope=scope.parent
        if scope is None:return
        if scope.type=='source_file':self.package_bindings.update(symbols);return
        # Parameters are visible in the function body; local bindings begin
        # after their declaration. Conservatively include control-statement
        # ranges; expressions are never evaluated to guess a shadow's value.
        start=scope.start_byte if node.type in ('parameter_declaration','variadic_parameter_declaration') else node.end_byte
        if node.type=='type_switch_statement':
            value=node.child_by_field_name('value');start=value.end_byte if value else node.start_byte
        if len(self.bindings)>=10000:raise ValueError('Go declaration allowance exceeded')
        self.bindings.append((symbols,start,scope.end_byte))

    def shadowed(self,name,node,package_bindings):
        if name in package_bindings:return True
        for index,(names,start,end) in enumerate(self.bindings):
            if index%128==0 and self.cancellation_check:self.cancellation_check()
            if name in names and start<=node.start_byte<end:return True
        return False

    def symbol(self,node):
        if node is None or not 0<node.end_byte-node.start_byte<=200:return None
        value=self.content[node.start_byte:node.end_byte].decode('utf-8')
        return value if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',value) else None

    def visit(self,node):
        self.declaration(node)
        if node.type=='import_spec':
            path=node.child_by_field_name('path');alias=node.child_by_field_name('name')
            raw=self.content[path.start_byte:path.end_byte] if path else b''
            if len(self.imports)>=1000:raise ValueError('Go import review allowance exceeded')
            name=self.symbol(alias) if alias else ('tls' if raw in (b'"crypto/tls"',b'`crypto/tls`') else None)
            if name:
                target=raw in (b'"crypto/tls"',b'`crypto/tls`')
                self.imports[name]=target if name not in self.imports else False
        elif node.type=='composite_literal':
            kind=node.child_by_field_name('type')
            if kind is None or kind.type!='qualified_type' or self.symbol(kind.child_by_field_name('name'))!='Config':return
            package=self.symbol(kind.child_by_field_name('package'))
            if package is None:return
            if len(self.candidates)>=1000:raise ValueError('Go configuration review allowance exceeded')
            body=node.child_by_field_name('body');fields={}
            for index,element in enumerate(body.named_children if body else []):
                if index%128==0 and self.cancellation_check:self.cancellation_check()
                if element.type!='keyed_element':continue
                key=element.child_by_field_name('key');value=element.child_by_field_name('value')
                name=self.symbol(key)
                if name not in ('InsecureSkipVerify','VerifyConnection','VerifyPeerCertificate'):continue
                if name in fields:fields[name]='ambiguous';continue
                children=[child for child in value.named_children if child.type!='comment'] if value else []
                expression=unwrap_parentheses(children[0],self.cancellation_check) if len(children)==1 else None
                fields[name]=expression.type if expression is not None else 'unresolved'
            if fields.get('InsecureSkipVerify')=='true':
                self.candidates.append((node,package,fields))

    def findings(self,cancellation_check=None,package_bindings=None,remaining_context_characters=64000):
        from .go_source_context import capture
        context_characters=0
        package_bindings=self.package_bindings if package_bindings is None else package_bindings
        observations=[]
        for node,package,fields in self.candidates:
            if cancellation_check:cancellation_check()
            if self.imports.get(package) is not True:continue
            if self.shadowed(package,node,self.package_bindings) or self.shadowed('true',node,package_bindings):continue
            callbacks={name:('absent' if name not in fields else 'explicit_nil' if fields[name]=='nil'
                and not self.shadowed('nil',node,package_bindings)
                else 'configured_unresolved') for name in ('VerifyConnection','VerifyPeerCertificate')}
            # Scope/binding symbols separate repeated local configurations while
            # ignoring comments, whitespace and unrelated literal values.
            context=[];parent=node.parent;depth=0
            while parent is not None:
                depth+=1
                if depth>128:raise ValueError('Go configuration context depth exceeded')
                if depth%32==0 and cancellation_check:cancellation_check()
                if parent.type in ('function_declaration','method_declaration','var_spec'):
                    context.append([parent.type,self.symbol(parent.child_by_field_name('name'))])
                    receiver=parent.child_by_field_name('receiver')
                    if receiver is not None:
                        pending=[receiver];types=[];count=0
                        while pending:
                            item=pending.pop();count+=1
                            if count>64:raise ValueError('Go receiver context allowance exceeded')
                            if item.type=='type_identifier':types.append(self.symbol(item))
                            pending.extend(reversed(item.named_children))
                        context.append(['receiver_type_symbols',types])
                elif parent.type in ('short_var_declaration','assignment_statement'):
                    left=parent.child_by_field_name('left')
                    context.append([parent.type,[self.symbol(n) for n in (left.named_children if left else [])[:10]]])
                parent=parent.parent
            evidence={'version':PROFILE,'import_path':'crypto/tls','lexical_type':'Config',
                'field':'InsecureSkipVerify','boolean_token':'true','custom_verification_fields':callbacks,
                'type_resolution_performed':False,'configuration_usage_verified':False,
                'boolean_identifier_resolution_performed':False}
            evidence['lexical_declaration_shadow_check_performed']=True
            source_context=capture(node,self.content,self.digest,
                remaining_characters=remaining_context_characters-context_characters,
                cancellation_check=cancellation_check)
            context_characters+=len(source_context['redacted_syntax'] or '')
            anchor=json.dumps([RULE,context,callbacks],sort_keys=True,separators=(',',':'))
            observations.append({'component':self.path,'line':node.start_point.row+1,
                'rule_id':RULE,'category':{'name':'TLS certificate verification configuration'},
                'severity':'not_established','confidence':'structural_observation_only',
                'observation':'Imported crypto/tls Config contains an InsecureSkipVerify true token; usage and custom verification require review',
                'status':'suspected','source_sha256':self.digest,
                'root_cause_sha256':hashlib.sha256(anchor.encode()).hexdigest(),
                'configuration_evidence':evidence,'reference':REFERENCE,
                'source_context':source_context,
                'runtime_validation_performed':False,'report_eligible':False})
        return observations
