"""Static potential callers of platform tests/oracles; never run analyzed code."""
import argparse
import ast
from collections import Counter, deque
import hashlib
import json
from pathlib import Path
import re
import shlex
import sys

UNKNOWN = object()


def analyze(worktree, deck_template, inventory, baseline):
    root = Path(worktree).resolve()
    files = {str(p.relative_to(root)): p for p in (root/'scripts').rglob('*')
             if p.is_file() and p.suffix in ('.py', '.sh', '.rs') and '__pycache__' not in p.parts}
    # Include platform test entrypoints outside scripts, while generated hidden
    # trees and symlinked build targets are not source candidates.
    for p in root.rglob('test*.py'):
        relative = p.relative_to(root)
        if p.is_file() and not any(part.startswith('.') for part in relative.parts):
            files[str(relative)] = p
    # Port recipes: scripts/ports-collection.py runs cports/<port>/build.sh, which
    # runs the port's recipe tests. They are parsed as callers, never candidates.
    for p in root.glob('cports/*/build.sh'):
        if p.is_file():
            files[str(p.relative_to(root))] = p
    graph = {name: set() for name in files}
    unknown = set()

    def local(path, caller):
        if not isinstance(path, (str, Path)):
            return None
        value = str(path)
        for prefix, replacement in (('${root}', str(root)), ('$root', str(root)),
                                    ('$R/platform', str(root)), ('${R}/platform', str(root)),
                                    ('$here', str(files[caller].parent) if caller in files else str(root/'scripts'))):
            value = value.replace(prefix, replacement)
        if '$' in value:
            return None
        p = Path(value)
        if not p.is_absolute():
            p = root/p
        try:
            name = str(p.resolve().relative_to(root))
        except ValueError:
            return None
        return name if name in files else None

    def link(caller, value, execution=True):
        name = local(value, caller)
        if name:
            # Importing a test/oracle can reuse helpers without running tests.
            requires_execution = re.search(r'^(test[s]?|judge|oracle)([_-]|$)|(^|[_-])selftest$', Path(name).stem)
            if execution or not requires_execution:
                graph.setdefault(caller, set()).add(name)

    def module(caller, name, level=0, execution=False):
        parent = files[caller].parent if caller in files else root/'scripts'
        bases = [parent, root/'scripts', root] if not level else [parent.joinpath(*(['..']*(level-1)))]
        for base in bases:
            target = base.joinpath(*name.split('.')) if name else base
            found = False
            for p in (target.with_suffix('.py'), target/'__init__.py'):
                if local(p, caller):
                    link(caller, p, execution=execution); found = True
            if found:
                return

    def value(node, env):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return env.get(node.id, UNKNOWN)
        if isinstance(node, (ast.List, ast.Tuple)):
            return [value(n, env) for n in node.elts]
        if isinstance(node, ast.Attribute):
            base = value(node.value, env)
            if isinstance(base, Path) and node.attr in ('parent', 'parents'):
                return getattr(base, node.attr)
            if isinstance(node.value, ast.Name) and node.value.id == 'sys' and node.attr == 'executable':
                return '/usr/bin/python3'
        if isinstance(node, ast.Subscript):
            base, index = value(node.value, env), value(node.slice, env)
            if isinstance(base, (list, tuple, type(Path('/').parents))) and isinstance(index, int):
                try:
                    return base[index]
                except IndexError:
                    pass
        if isinstance(node, ast.BinOp):
            left, right = value(node.left, env), value(node.right, env)
            if isinstance(node.op, ast.Div) and isinstance(left, (Path, str)) and isinstance(right, (Path, str)):
                return Path(left)/right
            if isinstance(node.op, ast.Add) and type(left) is type(right) and isinstance(left, (str, list)):
                return left+right
        if isinstance(node, ast.JoinedStr):
            parts = []
            for part in node.values:
                v = value(part.value, env) if isinstance(part, ast.FormattedValue) else value(part, env)
                if v is UNKNOWN:
                    return UNKNOWN
                parts.append(repr(v) if isinstance(part, ast.FormattedValue) and part.conversion == 114 else str(v))
            return ''.join(parts)
        if isinstance(node, ast.Call):
            label = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, 'attr', '')
            args = [value(n, env) for n in node.args]
            if any(a is UNKNOWN for a in args):
                return UNKNOWN
            if label in ('Path', 'str') and len(args) == 1 and isinstance(args[0], (str, Path)):
                return Path(args[0]) if label == 'Path' else str(args[0])
            if isinstance(node.func, ast.Attribute):
                base = value(node.func.value, env)
                if isinstance(base, Path):
                    if label in ('resolve', 'absolute') and not args:
                        return base.absolute()  # Do not open or import the named file.
                    if label == 'with_name' and len(args) == 1 and isinstance(args[0], str):
                        return base.with_name(args[0])
        return UNKNOWN

    SPAWN = ('run', 'Popen', 'check_call', 'check_output', 'call')

    def python(caller, text, depth=0):
        if depth > 4:
            unknown.add((caller, 'nested inline Python depth')); return
        tree = ast.parse(text, filename=caller)
        # Module-level wrappers `def run(argv, ...): subprocess.run(argv, ...)`:
        # a call of the wrapper is a subprocess call with the same argv. Only a
        # first parameter passed unchanged as the subprocess argv qualifies.
        wrappers = set()
        for node in tree.body:
            if not isinstance(node, ast.FunctionDef) or not node.args.args:
                continue
            first = node.args.args[0].arg
            rebound = any(isinstance(n, ast.Name) and n.id == first and isinstance(n.ctx, (ast.Store, ast.Del))
                          for n in ast.walk(node))
            passes = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                         and isinstance(n.func.value, ast.Name) and n.func.value.id == 'subprocess'
                         and n.func.attr in SPAWN and n.args and isinstance(n.args[0], ast.Name)
                         and n.args[0].id == first for n in ast.walk(node))
            if passes and not rebound:
                wrappers.add(node.name)

        def spawn(node, env):
            argv = value(node.args[0], env)
            if isinstance(argv, list):
                command(caller, ['<dynamic>' if x is UNKNOWN else str(x) for x in argv], depth)
            elif isinstance(argv, str):
                shell(caller, argv)
            else:
                unknown.add((caller, f'line {node.lineno}: dynamic subprocess argv'))

        def statements(nodes, env):
            for node in nodes:
                visit(node, env)

        def visit(node, env):
            if isinstance(node, ast.Import):
                for name in node.names:
                    module(caller, name.name)
            elif isinstance(node, ast.ImportFrom):
                module(caller, node.module or '', node.level)
                for name in node.names:
                    if name.name != '*':
                        module(caller, '.'.join(filter(None, (node.module, name.name))), node.level)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                child = dict(env)
                if hasattr(node, 'args'):
                    for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
                        child.pop(arg.arg, None)
                statements(node.body, child)
                return
            elif isinstance(node, ast.For):
                items = value(node.iter, env)
                if isinstance(node.target, ast.Name) and isinstance(items, (list, tuple)):
                    for item in items:
                        child = dict(env, **{node.target.id: item}); statements(node.body, child)
                else:
                    child = dict(env)
                    if isinstance(node.target, ast.Name):
                        child.pop(node.target.id, None)
                    statements(node.body, child)
                statements(node.orelse, dict(env)); return
            elif isinstance(node, ast.If):
                # Conditional imports are potential paths, not runtime coverage.
                if not (isinstance(node.test, ast.Constant) and node.test.value is False):
                    statements(node.body, dict(env))
                statements(node.orelse, dict(env)); return
            elif isinstance(node, ast.Call):
                label = node.func.id if isinstance(node.func, ast.Name) else getattr(node.func, 'attr', '')
                if label in ('spec_from_file_location', 'run_path', 'import_module') and node.args:
                    arg = node.args[1] if label == 'spec_from_file_location' and len(node.args)>1 else node.args[0]
                    v = value(arg, env)
                    if label == 'import_module' and isinstance(v, str):
                        module(caller, v)
                    elif v is not UNKNOWN:
                        link(caller, v, execution=label == 'run_path')
                    else:
                        unknown.add((caller, f'line {node.lineno}: dynamic {label}'))
                if (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == 'subprocess' and label in SPAWN and node.args):
                    spawn(node, env)
                elif isinstance(node.func, ast.Name) and node.func.id in wrappers and node.args:
                    spawn(node, env)
            for child in ast.iter_child_nodes(node):
                visit(child, env)
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                v = value(node.value, env) if node.value else UNKNOWN
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        env[target.id] = v
        statements(tree.body, {'__file__': str(files[caller]) if caller in files else str(root/'scripts/inline.py')})

    def command(caller, words, depth=0):
        if not words:
            return
        # Prefixes do not execute their arguments as arbitrary shell source.
        while words and (words[0] in ('env', 'nice', 'timeout', 'exec', 'command') or
                         (caller == 'scripts/check-all.sh' and words[0] == 'extended') or
                         words[0].startswith('-') or re.fullmatch(r'\d+(?:[smh])?', words[0]) or
                         re.match(r'^[A-Za-z_]\w*=', words[0])):
            words = words[1:]
        if not words:
            return
        program = Path(words[0]).name
        if program in ('python', 'python3', 'sh', 'bash', 'dash', '.'):
            args = words[1:]
            if '-c' in args and args.index('-c')+1<len(args):
                text = args[args.index('-c')+1]
                if program.startswith('python'):
                    try:
                        python(caller, text, depth+1)
                    except SyntaxError:
                        unknown.add((caller, 'unresolved or deliberately invalid inline Python'))
                else:
                    shell(caller, text)
                return
            if program.startswith('python') and '-m' in args:
                index = args.index('-m')
                if index+1<len(args): module(caller, args[index+1], execution=True)
                return
            for word in args:
                if not word.startswith('-'):
                    link(caller, word); break
        else:
            link(caller, words[0])
        shell_target = program in ('python', 'python3', 'sh', 'bash', 'dash', '.') or local(words[0], caller)
        dynamic_program = any(c in words[0] for c in '$*?[')
        if (shell_target or dynamic_program) and any(
                '<dynamic>' in w or any(c in w for c in '$*?[') for w in words):
            unknown.add((caller, 'unresolved shell/argv expansion'))


    def shell_commands(text):
        lexer = shlex.shlex(text, posix=True, punctuation_chars=';&|()\n')
        lexer.wordchars += '{}:$'
        lexer.whitespace = ' \t\r'
        lexer.commenters = '#'
        words = []
        for token in lexer:
            if token in ('{', '}') or token and all(c in ';&|()\n' for c in token):
                if words:
                    yield words
                words = []
            elif token in ('then','do','else','elif','if','while','until','!') and not words:
                continue
            else:
                words.append(token)
        if words:
            yield words

    def shell(caller, text):
        for function in re.findall(r'^\s*([A-Za-z_]\w*)\s*\(\)\s*\{', text, re.M):
            if not (caller == 'scripts/check-all.sh' and function == 'extended'):
                unknown.add((caller, 'unresolved shell function: '+function))
        # Lex commands, not filename mentions. Heredoc data is removed before
        # tokenization; inline Python is inspected only at a Python invocation.
        lines = iter(text.splitlines(True)); clean = []
        for line in lines:
            match = re.search(r'<<-?\s*[\'\"]?([A-Za-z_]\w*)[\'\"]?', line)
            if match:
                body = []
                for part in lines:
                    if part.strip() == match[1]: break
                    body.append(part)
                if re.search(r'\bpython3?\b', line):
                    try: python(caller, ''.join(body))
                    except SyntaxError: unknown.add((caller, 'unresolved Python heredoc'))
                clean.append(line[:match.start()]+'\n')
            else:
                clean.append(line)
        # `VAR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)` names the script's own
        # directory. A closed case allowlist constrains a single binding
        # after the guard. Neither shape models general shell control flow.
        text = ''.join(clean).replace('\\\n', '')
        here = re.compile(r'^[ \t]*([A-Za-z_]\w*)=\$\(CDPATH= cd -- "\$\(dirname "\$0"\)" && pwd\)[ \t]*$', re.M)
        aliases = {m[1]: m.end() for m in here.finditer(text)} if caller in files else {}
        guards = list(re.finditer(
            r'^[ \t]*case "\$([A-Za-z_]\w*)" in[ \t]*\n[ \t]*([\w.-]+(?:\|[\w.-]+)*)\)[ \t]*;;[ \t]*\n'
            r'[ \t]*\*\)[ \t]*exit [1-9]\d*[ \t]*;;[ \t]*\n[ \t]*esac[ \t]*$', text, re.M))
        names = set(aliases) | {m[1] for m in guards}
        if not names:
            for words in shell_commands(text):
                command(caller, words)
            return

        # Split only at the physical line ends of admitted assignment/guard
        # shapes. If a split cuts a quoted token, withhold all such expansion.
        stops = sorted({0, len(text), *aliases.values(), *(m.end() for m in guards)})
        try:
            segments = [(start, list(shell_commands(text[start:end]))) for start, end in zip(stops, stops[1:])]
        except ValueError:
            segments = [(0, list(shell_commands(text)))]
            aliases = {}
            guards = []

        assignments = Counter()
        rebound = set()
        resets_positional = False
        assignment = re.compile(r'^([A-Za-z_]\w*)=')
        for _, commands in segments:
            for words in commands:
                for word in words:
                    if match := assignment.match(word):
                        assignments[match[1]] += 1
                head = next((i for i, word in enumerate(words) if not assignment.match(word)), len(words))
                operation, *operands = (words[head:] or [''])
                if operation == 'command':
                    if operands[:1] == ['-p']:
                        operands = operands[1:]
                    if operands[:1] == ['--']:
                        operands = operands[1:]
                if operation in ('command', 'builtin') and operands:
                    operation, *operands = operands
                if operation == 'for':
                    rebound.update(operands[:1])
                if operation in ('read', 'unset'):
                    rebound.update(operands)
                # Treat operands conservatively, including an explicit
                # positional reset to an empty list. Option-only set is fine.
                if operation == 'set' and (
                        '--' in operands or any(word in ('-', '+') for word in operands[:-1])
                        or any(not word.startswith(('-', '+')) for word in operands)):
                    resets_positional = True
        activation = {}
        for name, offset in aliases.items():
            if assignments[name] == 1 and name not in rebound:
                activation.setdefault(offset, {})[name] = [str(files[caller].parent)]
        guard_counts = Counter(m[1] for m in guards)
        for guard in guards:
            name = guard[1]
            if (guard_counts[name] == assignments[name] == 1 and name not in aliases
                    and name not in rebound and not resets_positional
                    and re.search(r'^[ \t]*' + name + r'=', text[:guard.start()], re.M)):
                activation.setdefault(guard.end(), {})[name] = guard[2].split('|')

        patterns = {name: re.compile(r'\$(?:\{' + name + r'\}|' + name + r'(?!\w))') for name in sorted(names)}
        active = {}

        def substitute(words):
            expanded = [words]
            for name, pattern in patterns.items():
                if not any(pattern.search(word) for word in words):
                    continue
                # Withhold expansion before the activation or after detecting
                # an ambiguous binding, even for names with a local fallback.
                expanded = [
                    [pattern.sub(lambda _: replacement, word) for word in arguments]
                    for arguments in expanded
                    for replacement in active.get(name, ('$__reachability_unresolved',))
                ]
            for arguments in expanded:
                command(caller, arguments)

        for offset, commands in segments:
            active.update(activation.get(offset, {}))
            for words in commands:
                substitute(words)

    candidates = set()
    sources_sha256 = {}
    for name, path in files.items():
        raw = path.read_bytes()
        text = raw.decode('utf-8')
        sources_sha256[name] = hashlib.sha256(raw).hexdigest()
        # A Python oracle need not name itself judge/oracle or use a specific
        # assertion helper. Include every Python module, avoiding that blind spot.
        if path.suffix == '.py' or re.search(r'(^|[_-])(test[s]?|judge|oracle)([_-]|$)', path.stem):
            candidates.add(name)
        if path.suffix == '.py':
            python(name, text)
        elif path.suffix == '.sh':
            try: shell(name, text)
            except ValueError as error: unknown.add((name, 'shell tokenization: '+str(error)))
    seeds = ['scripts/check-all.sh']
    deck = Path(deck_template).read_text(); active = False; selected = []
    for line in deck.splitlines(True):
        if re.search(r'^\s*cd\s+["\']?\$\{?R\}?/platform\b', line): active=True
        elif re.search(r'^\s*cd\s+["\']?\$\{?R\}?/kernel\b', line): active=False
        if active: selected.append(line)
    if not selected:
        raise ValueError('deck template has no explicit platform working-directory section')
    shell('<deck>', ''.join(selected));seeds.append('<deck>')
    for number, line in enumerate(Path(inventory).read_text().splitlines(),1):
        if not line.strip() or line.startswith('#'): continue
        parts=line.split('\t',4)
        if len(parts)!=5: raise ValueError(f'malformed inventory row {number}')
        if parts[0]=='platform':
            name=f'<inventory:{number}>';shell(name,parts[4]);seeds.append(name)
    reached = {s:[s] for s in seeds};queue=deque(seeds)
    while queue:
        parent=queue.popleft()
        for child in sorted(graph.get(parent,())):
            if child not in reached:
                reached[child]=[*reached[parent],child];queue.append(child)
    def unique_fields(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise ValueError('duplicate baseline field: '+key)
            result[key] = item
        return result
    debt=json.loads(Path(baseline).read_text(),object_pairs_hook=unique_fields)
    if not isinstance(debt,dict) or type(debt.get('schema_version')) is not int or debt['schema_version'] != 1:
        raise ValueError('unsupported reachability baseline schema')
    entries=debt.get('entries')
    if not isinstance(entries,dict) or any(not isinstance(k,str) or Path(k).is_absolute() or not (k.startswith('scripts/') or (Path(k).name.startswith('test') and Path(k).suffix == '.py')) or '..' in Path(k).parts or any(c in k for c in '*?[') or not isinstance(v,str) or not v.strip() for k,v in entries.items()):
        raise ValueError('baseline needs exact relative scripts/test paths and a nonempty class per entry')
    orphans=sorted(candidates-reached.keys())
    return {'schema_version':1,'worktree':str(root),'candidates':sorted(candidates),'reachable':{n:reached[n] for n in sorted(reached) if n in files},
            'analyzer_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'sources_sha256':sources_sha256,
            'unreachable':orphans,
            'new_unreachable':[n for n in orphans if n not in entries],
            'baseline_unreached':{n:entries[n] for n in orphans if n in entries},
            'baseline_reached':sorted(set(entries)&reached.keys()),
            'baseline_missing':sorted(set(entries)-files.keys()),
            'unresolved':[{'caller':c,'detail':d} for c,d in sorted(unknown) if c in reached],
            'inputs_sha256':{str(p):hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in (Path(deck_template),Path(inventory),Path(baseline),root/'scripts/check-all.sh')}}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worktree',required=True);parser.add_argument('--deck-template',required=True)
    parser.add_argument('--inventory',required=True);parser.add_argument('--baseline',required=True);parser.add_argument('--json')
    args=parser.parse_args()
    try:
        result=analyze(args.worktree,args.deck_template,args.inventory,args.baseline)
    except (ValueError,OSError,SyntaxError) as error:
        print('REACHABILITY INVALID: '+str(error),file=sys.stderr);return 2
    for path in result['new_unreachable']: print('UNREACHABLE_NEW '+path)
    for path,kind in result['baseline_unreached'].items(): print('BASELINE_UNREACHED '+path+' class='+kind)
    for path in result['baseline_reached']: print('BASELINE_REACHED '+path+' remove_from_baseline=true')
    for path in result['baseline_missing']: print('BASELINE_MISSING '+path)
    blocked=bool(result['new_unreachable'] or result['baseline_reached'] or result['baseline_missing'])
    print(f"REACHABILITY {'FAIL' if blocked else 'OK'} candidates={len(result['candidates'])} new_unreached={len(result['new_unreachable'])} baseline_unreached={len(result['baseline_unreached'])} baseline_reached={len(result['baseline_reached'])} unresolved_dynamic_sites={len(result['unresolved'])}")
    if args.json: Path(args.json).write_text(json.dumps(result,indent=2)+'\n')
    return int(blocked)


if __name__=='__main__':sys.exit(main())
