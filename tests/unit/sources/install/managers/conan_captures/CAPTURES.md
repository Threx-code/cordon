# Captures: Conan recipe of zlib/1.3.1

| file | source | licence | how it was taken | sha256 |
|---|---|---|---|---|
| conanfile.py.txt | ConanCenter recipe zlib/1.3.1#cac0f6daea041b0ccf42934163defb20 (conan-center-index) | MIT | `conan download` with the real Conan 2.9.3 client in a throwaway container, then the files copied out of `conan cache path` (`conanfile.py` kept as `conanfile.py.txt` so it is not linted or run) | 4ca5db5afe62e282e598c1a53951a95fbc432b67d4284449164a784fdb67f932 |
| conandata.yml | ConanCenter recipe zlib/1.3.1#cac0f6daea041b0ccf42934163defb20 (conan-center-index) | MIT | `conan download` with the real Conan 2.9.3 client in a throwaway container, then the files copied out of `conan cache path` (`conanfile.py` kept as `conanfile.py.txt` so it is not linted or run) | b504ce8c2c1ead47fb080f3f079bf843d469e2f45ff0bb8db1a36951ecc987df |
| conanmanifest.txt | ConanCenter recipe zlib/1.3.1#cac0f6daea041b0ccf42934163defb20 (conan-center-index) | MIT | `conan download` with the real Conan 2.9.3 client in a throwaway container, then the files copied out of `conan cache path` (`conanfile.py` kept as `conanfile.py.txt` so it is not linted or run) | c41370395fbd66d7f9dbe65d3e579a23b5e7a66409a9dc658656afd27f333a25 |

Notes. These files cover the recipe step. The binaries step (`conan graph info`, then each package id's download) is tested against a
fake client whose graph has the documented shape: no real client output of `graph info` or of a binary download is captured, because
capturing one needs a Conan client with network and the rule is that only the named fetchers have network. A build from source is
refused rather than checked (see the planner's docstring).
