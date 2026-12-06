import argparse
import json
import sys

from . import core, listcheck, names


class UsageError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)

    def exit(self, status=0, message=None):
        raise UsageError(message or 'invalid arguments')


def _parser():
    parser = Parser(prog='uuid-check', add_help=False)
    commands = parser.add_subparsers(dest='command', required=True, parser_class=Parser)
    for command in ('parse', 'name', 'limits', 'list'):
        p = commands.add_parser(command, add_help=False)
        p.add_argument('--json', action='store_true')
        p.add_argument('--strict', action='store_true')
        if command in ('parse', 'list'):
            p.add_argument('--now')
            p.add_argument('--max-skew-seconds', default='300')
        if command == 'parse':
            p.add_argument('uuids', nargs='+')
        elif command == 'list':
            p.add_argument('file')
        elif command == 'name':
            p.add_argument('--namespace', required=True)
            p.add_argument('--name', required=True)
            p.add_argument('--version', choices=('3', '5', '8'), default='5')
    return parser


def _number(text, length, maximum):
    if not 1 <= len(text) <= length or any(c not in '0123456789' for c in text) or int(text) > maximum:
        raise UsageError('invalid numeric argument')
    return int(text)


def _summary(findings):
    return {name + 's': sum(f.severity == name for f in findings) for name in ('error', 'warning', 'info')}


def _line(f):
    return '%s %s: %s' % (f.severity, f.code, f.message)


def main(argv=None, stdout=None, stderr=None, opener=open):
    argv = sys.argv[1:] if argv is None else argv
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        args = _parser().parse_args(argv)
        now, skew = None, 300
        if args.command in ('parse', 'list'):
            if args.now is not None:
                now = _number(args.now, 12, 999999999999)
            skew = _number(args.max_skew_seconds, 8, 31536000)
        if args.command == 'limits':
            result = {'v1_v6_end': core.format_ticks(core.LIMIT_60), 'v7_end': core.format_unix_ms(core.LIMIT_48)}
            if args.json:
                stdout.write(json.dumps(result, sort_keys=True) + '\n')
            else:
                stdout.write('v1_v6_end: %s (RFC 9562 Section 6.1 prints 5623; Erratum 8288 corrects it to 5236)\nv7_end: %s\n' % (result['v1_v6_end'], result['v7_end']))
            return 0
        if args.command == 'name':
            namespace = names.NAMESPACES.get(args.namespace)
            if namespace is None:
                namespace, _ = core.parse_text(args.namespace)
                if namespace is None:
                    raise UsageError('invalid namespace')
            try:
                name = args.name.encode('utf-8')
            except UnicodeEncodeError:
                raise UsageError('the name is not UTF-8 encodable')
            if len(name) > 4096:
                raise UsageError('the name is longer than 4096 bytes')
            value = names.name_based(int(args.version), namespace, name)
            desc, fs = core.describe(value)
            items, values, findings = [(desc, fs)], [value], fs[:]
        elif args.command == 'parse':
            items, values, findings = [], [], []
            for text in args.uuids:
                value, fs = core.parse_text(text)
                if value is None:
                    desc = {'uuid': None}
                else:
                    values.append(value)
                    desc, extra = core.describe(value, now, skew)
                    fs += extra
                items.append((desc, fs))
                findings.extend(fs)
        else:
            try:
                with opener(args.file, 'rb') as stream:
                    data = stream.read(1048577)
            except OSError:
                raise UsageError('cannot read the input file')
            if len(data) > 1048576:
                raise UsageError('the input file is larger than 1048576 bytes')
            try:
                text = data.decode('utf-8')
            except UnicodeDecodeError:
                raise UsageError('the input file is not UTF-8')
            values, findings = listcheck.check_text(text, now, skew)
        note = core.SECURITY_NOTE if args.command != 'name' and any(core.is_time_based(v) for v in values) else None
        summary = _summary(findings)
        if args.json:
            if args.command == 'list':
                report = {'count': len(values), 'findings': [f._asdict() for f in findings], 'note': note, 'summary': summary}
            else:
                report = {'items': [dict(desc, findings=[f._asdict() for f in fs]) for desc, fs in items], 'note': note, 'summary': summary}
            stdout.write(json.dumps(report, sort_keys=True) + '\n')
        else:
            if args.command == 'list':
                stdout.write('count: %d\n' % len(values))
                for f in findings:
                    stdout.write(_line(f) + '\n')
            else:
                for desc, fs in items:
                    for key in ('uuid', 'variant', 'version', 'time', 'clock_seq', 'node', 'as_v1', 'as_v6'):
                        if key in desc:
                            stdout.write('%s: %s\n' % (key, 'invalid' if desc[key] is None else desc[key]))
                    for f in fs:
                        stdout.write(_line(f) + '\n')
                    stdout.write('\n')
            if note:
                stdout.write('note: ' + note + '\n')
            stdout.write('summary: %d errors, %d warnings, %d infos\n' % (summary['errors'], summary['warnings'], summary['infos']))
        return 1 if summary['errors'] or (args.strict and summary['warnings']) else 0
    except UsageError as exc:
        stderr.write('uuid-check: error: ' + json.dumps(str(exc))[1:-1] + '\n')
        return 2


if __name__ == '__main__':
    sys.exit(main())
