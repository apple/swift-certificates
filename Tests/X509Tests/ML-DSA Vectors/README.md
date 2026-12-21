# ML-DSA test vectors

`<algorithm>.x5c.pem` and `<algorithm>.sk_pkcs8.pem` are the `x5c` and `sk_pkcs8` values of the
`id-<algorithm>` test case in RFC 10073 Appendix E, base64-decoded and re-encoded as PEM.

`ML-DSA-65.both_pkcs8.pem` is `ML-DSA-65.sk_pkcs8.pem` in the RFC 9881 `both` form, written by
`openssl pkey -provparam ml-dsa.output_formats=seed-priv` with OpenSSL 3.5.9.
