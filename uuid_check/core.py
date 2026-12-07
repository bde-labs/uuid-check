from typing import NamedTuple


class Finding(NamedTuple):
    severity: str
    code: str
    message: str


MAX_TEXT = 64
GREGORIAN_OFFSET = 0x01B21DD213814000
LIMIT_60 = 2**60 - 1
LIMIT_48 = 2**48 - 1
SECURITY_NOTE = "UUIDs MUST NOT be used as security capabilities (RFC 9562 Section 8)."


def parse_text(text):
    if len(text) > MAX_TEXT:
        return None, [Finding('error', 'TOO_LONG', 'the text is longer than 64 characters')]
    findings = []
    if text[:9].lower() == 'urn:uuid:':
        body, start = text[9:], 9
        findings.append(Finding('info', 'URN_FORM', 'urn:uuid: prefix accepted'))
    elif text.startswith('{'):
        if len(text) < 2 or not text.endswith('}'):
            return None, [Finding('error', 'BAD_BRACES', 'an opening brace needs a closing brace at the end')]
        body, start = text[1:-1], 1
        findings.append(Finding('info', 'BRACE_FORM', 'braces accepted'))
    else:
        body, start = text, 0
    for i in range(min(len(body), 36)):
        dash = i in (8, 13, 18, 23)
        if (dash and body[i] != '-') or (not dash and body[i] not in '0123456789abcdefABCDEF'):
            return None, [Finding('error', 'BAD_CHARACTER', 'expected a %s at offset %d' % ('dash' if dash else 'hex digit', start + i))]
    if len(body) != 36:
        return None, [Finding('error', 'BAD_LENGTH', 'expected 36 characters, got %d' % len(body))]
    return int(body.replace('-', ''), 16), findings


def canonical(value):
    s = '%032x' % value
    return '-'.join((s[:8], s[8:12], s[12:16], s[16:20], s[20:]))


def version_of(value):
    return (value >> 76) & 15


def variant_name(value):
    n = (value >> 60) & 15
    return 'NCS' if n < 8 else 'RFC 9562' if n < 12 else 'Microsoft' if n < 14 else 'future'


def is_time_based(value):
    return variant_name(value) == 'RFC 9562' and version_of(value) in (1, 6, 7)


def gregorian_ticks(value):
    if variant_name(value) != 'RFC 9562':
        return None
    v = version_of(value)
    if v == 1:
        return ((value >> 64 & 0xfff) << 48) | ((value >> 80 & 0xffff) << 32) | (value >> 96)
    if v == 6:
        return ((value >> 96) << 28) | ((value >> 80 & 0xffff) << 12) | (value >> 64 & 0xfff)
    return None


def unix_ms(value):
    return value >> 80 if variant_name(value) == 'RFC 9562' and version_of(value) == 7 else None


def v1_to_v6(value):
    t = gregorian_ticks(value)
    if t is None or version_of(value) != 1:
        raise ValueError('expected UUIDv1')
    return ((t >> 28) << 96) | ((t >> 12 & 0xffff) << 80) | (6 << 76) | ((t & 0xfff) << 64) | (value & (2**64-1))


def v6_to_v1(value):
    t = gregorian_ticks(value)
    if t is None or version_of(value) != 6:
        raise ValueError('expected UUIDv6')
    return ((t & 0xffffffff) << 96) | ((t >> 32 & 0xffff) << 80) | (1 << 76) | ((t >> 48) << 64) | (value & (2**64-1))


def _format(units, scale, digits):
    seconds, fraction = divmod(units, scale)
    days, seconds = divmod(seconds, 86400)
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    year = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + (3 if mp < 10 else -9)
    year += month <= 2
    hour, seconds = divmod(seconds, 3600)
    minute, second = divmod(seconds, 60)
    return '%04d-%02d-%02dT%02d:%02d:%02d.%0*dZ' % (year, month, day, hour, minute, second, digits, fraction)


def format_ticks(ticks):
    return _format(ticks - GREGORIAN_OFFSET, 10**7, 7)


def format_unix_ms(ms):
    return _format(ms, 1000, 3)


def describe(value, now=None, max_skew=300):
    variant = variant_name(value)
    result = {'uuid': canonical(value), 'variant': variant}
    findings = []
    if value == 0:
        findings.append(Finding('info', 'NIL', 'the Nil UUID (all bits zero)'))
    elif value == 2**128-1:
        findings.append(Finding('info', 'MAX', 'the Max UUID (all bits one)'))
    elif variant != 'RFC 9562':
        findings.append(Finding('info', 'OTHER_VARIANT', 'the %s variant is not decoded' % variant))
    else:
        v = version_of(value)
        result['version'] = v
        if v == 0 or v >= 9:
            findings.append(Finding('warning', 'UNKNOWN_VERSION', 'version %d is not defined by RFC 9562' % v))
        elif v == 2:
            findings.append(Finding('info', 'DCE_NOT_DECODED', 'version 2 (DCE Security) fields are not decoded'))
        elif v == 8:
            findings.append(Finding('info', 'CUSTOM_V8', 'version 8 fields are implementation-specific'))
        elif v in (1, 6):
            ticks = gregorian_ticks(value)
            result.update(time=format_ticks(ticks), timestamp=ticks, clock_seq=(value >> 48) & 0x3fff, node='%012x' % (value & (2**48-1)))
            result['as_v6' if v == 1 else 'as_v1'] = canonical(v1_to_v6(value) if v == 1 else v6_to_v1(value))
            if not (value >> 40) & 1:
                findings.append(Finding('warning', 'MAC_NODE', 'the node multicast bit is 0, so it may be a real MAC address (RFC 9562 Sections 6.10 and 8)'))
            if now is not None and ticks - GREGORIAN_OFFSET > (now + max_skew) * 10**7:
                findings.append(Finding('warning', 'FUTURE_TIMESTAMP', 'the time is more than %d seconds after --now' % max_skew))
        elif v == 7:
            ms = unix_ms(value)
            result.update(time=format_unix_ms(ms), timestamp=ms)
            if now is not None and ms > (now + max_skew) * 1000:
                findings.append(Finding('warning', 'FUTURE_TIMESTAMP', 'the time is more than %d seconds after --now' % max_skew))
    return result, findings
