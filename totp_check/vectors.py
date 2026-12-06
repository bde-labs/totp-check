SEED20 = b"12345678901234567890"
SEED32 = b"12345678901234567890123456789012"
SEED64 = (SEED20 * 4)[:64]
RFC4226_VALUES = "755224 287082 359152 969429 338314 254676 287922 162583 399871 520489".split()
RFC6238_TIMES = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000]
RFC6238_VALUES = {
    "SHA1": "94287082 07081804 14050471 89005924 69279037 65353130".split(),
    "SHA256": "46119246 68084774 67062674 91819424 90698825 77737706".split(),
    "SHA512": "90693936 25091201 99943326 93441116 38618901 47863826".split(),
}
RFC6238_SEEDS = {"SHA1": SEED20, "SHA256": SEED32, "SHA512": SEED64}


def run_vectors(hotp_fn):
    rows = []
    def add(source, algorithm, time, counter, expected, key, digits):
        computed = hotp_fn(key, counter, digits, algorithm)
        rows.append(dict(source=source, algorithm=algorithm, time=time, counter=counter,
                         expected=expected, computed=computed, **{"pass": computed == expected}))
    for counter, expected in enumerate(RFC4226_VALUES):
        add("RFC 4226", "SHA1", None, counter, expected, SEED20, 6)
    for algorithm, values in RFC6238_VALUES.items():
        for time, expected in zip(RFC6238_TIMES, values):
            add("RFC 6238", algorithm, time, time // 30, expected, RFC6238_SEEDS[algorithm], 8)
    return rows


def erratum_2866_matches(hotp_fn):
    return sum(hotp_fn(SEED20, t // 30, 8, a) == v for a in ("SHA256", "SHA512")
               for t, v in zip(RFC6238_TIMES, RFC6238_VALUES[a]))
