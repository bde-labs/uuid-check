from . import core


def check_text(text, now=None, max_skew=300):
    values, lines, findings = [], [], []
    for number, line in enumerate(text.split('\n'), 1):
        line = line.strip(' \t\r')
        if not line or line.startswith('#'):
            continue
        value, fs = core.parse_text(line)
        if value is not None:
            values.append(value)
            lines.append(number)
            _, extra = core.describe(value, now, max_skew)
            fs += extra
        findings.extend(core.Finding(f.severity, f.code, 'line %d: %s' % (number, f.message)) for f in fs)
    if not values and not findings:
        return [], [core.Finding('error', 'EMPTY_LIST', 'the file has no UUID lines')]
    seen = {}
    for value, line in zip(values, lines):
        if value in seen:
            findings.append(core.Finding('error', 'DUPLICATE', 'line %d repeats line %d' % (line, seen[value])))
        else:
            seen[value] = line
    kinds = {('v%d' % core.version_of(v)) if core.variant_name(v) == 'RFC 9562' else core.variant_name(v) for v in values}
    if len(kinds) > 1:
        findings.append(core.Finding('warning', 'MIXED_VERSIONS', 'the list mixes ' + ', '.join(sorted(kinds))))
    elif kinds == {'v1'}:
        if sorted(values) != sorted(values, key=lambda v: (core.gregorian_ticks(v), v)):
            findings.append(core.Finding('info', 'V1_TEXT_ORDER', 'sorting these UUIDv1 values as text does not sort them by time (RFC 9562 Section 6.11)'))
    elif kinds in ({'v6'}, {'v7'}):
        for i in range(1, len(values)):
            a, b = values[i-1], values[i]
            if b < a:
                if kinds == {'v6'}:
                    delta = core.gregorian_ticks(a) - core.gregorian_ticks(b)
                    amount = '%d.%04d' % divmod(delta, 10000)
                else:
                    amount = str(core.unix_ms(a) - core.unix_ms(b))
                findings.append(core.Finding('warning', 'OUT_OF_ORDER', 'line %d sorts before line %d; the clock steps back %s ms' % (lines[i], lines[i-1], amount)))
    return values, findings
