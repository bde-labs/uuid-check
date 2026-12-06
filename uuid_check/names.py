import hashlib

NAMESPACES = {name: int(prefix + '9dad11d180b400c04fd430c8', 16) for name, prefix in [('dns', '6ba7b810'), ('url', '6ba7b811'), ('oid', '6ba7b812'), ('x500', '6ba7b814')]}


def name_based(version, namespace, name):
    if version not in (3, 5, 8) or not 0 <= namespace < 2**128:
        raise ValueError('invalid version or namespace')
    data = namespace.to_bytes(16, 'big') + name
    digest = {3: hashlib.md5, 5: hashlib.sha1, 8: hashlib.sha256}[version](data).digest()
    value = int.from_bytes(digest[:16], 'big')
    return (value & ~(15 << 76) & ~(3 << 62)) | (version << 76) | (2 << 62)


def v8_from_fields(custom_a, custom_b, custom_c):
    if not (0 <= custom_a < 2**48 and 0 <= custom_b < 2**12 and 0 <= custom_c < 2**62):
        raise ValueError('invalid fields')
    return (custom_a << 80) | (8 << 76) | (custom_b << 64) | (2 << 62) | custom_c
