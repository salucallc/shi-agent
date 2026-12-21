# The draft texts

Fetched from https://www.ietf.org/archive/id/ on 2026-12-21. The modules in `shi_agent/nhe/` are written
from these texts, and the HCTP tests extract Appendix A's expected values from `draft-ruvalcaba-hctp-01.txt`.

One change from the published files: each form feed (a page break, alone on its line) was removed,
because the merge gate refuses control characters in tracked files. The line stays, empty. Nothing
else differs. To check a copy, delete the form feeds from the published file and compare hashes:
`python -c "import sys,hashlib;print(hashlib.sha256(open(sys.argv[1],'rb').read().replace(b'\x0c',b'')).hexdigest())" FILE`.

| File | SHA-256 as published | SHA-256 of this copy | Form feeds removed |
|---|---|---|---|
| draft-ruvalcaba-hctp-01.txt | `58c330084dde56656c26422e98539c1727f79cc04a6f1c48cf8ba0c76aaeeae4` | `a092e74818724b86eacbebfa6dd47f9671dd0cca8a48c7276b3163a98b609d86` | 34 |
| draft-ruvalcaba-nhe-arch-00.txt | `e902692acb7321db73f1d0d79f11eed06621d7ccaa9dc471068e3df264c30616` | `cf3be2240ee63ba94b148e8912f607a462e980e5c2d063db7cb9210f466e992e` | 9 |
| draft-ruvalcaba-nhe-audit-00.txt | `21def360e671962d86a065b4c62657de94d87bb4fe613488b1895f06ccbd7341` | `3467f3e6839926d20ae9eba9d79973addf596353c958c26359d3ff4ab26712de` | 7 |
| draft-ruvalcaba-nhe-authz-00.txt | `6f042e9c9cec3b8ed32a65c9d766afc83940645b93077ea62e56a5872a425de9` | `7e2016ec10c74bbe76ba89991b63dd5bf4357e6147b5c3da4d46b3b6fe8a4d75` | 6 |
| draft-ruvalcaba-nhe-bootstrap-00.txt | `35d3f27deac2722429c46e4c6aaaf30e035aaf73d74f14359d56727bafd64f71` | `c920ae312274c6509d5cae2008c3c36958fa7936ddbcb7a750fa72b8c5adc8c4` | 6 |
| draft-ruvalcaba-nhe-identity-00.txt | `9934a23a1b79ba6d9e19f315e665f133abab5f2344bc9aa6b79d2c10b7abfb6a` | `705e6b48c8c5f548135f5dde0b8c3a35e903e32622267d8b13df1367302b4472` | 7 |
| draft-ruvalcaba-nhe-memory-00.txt | `30e69a39e5c82b072164ff0decf620821667b1258e9d3d62dafd4f479d6d0212` | `58d2c6c7b29511c2fd4be23af8c899a7fa13359366d9f3c97b385af6ae2bcf64` | 8 |
| draft-ruvalcaba-nhe-mesh-00.txt | `1a523e231111534ca570cac4dfe5331ae764f6dedda7838f58caa30c3eee6cda` | `1f5e3da351c87d95258352de0a8f34ed98f0c1fd66d5144a8cc90a7fe5d7800e` | 5 |
