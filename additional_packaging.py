"""ucc-gen build hook (ucc-gen calls cleanup_output_files() after the build).

Swaps the vendored urllib3 for a fixed 2.x. splunktaucclib 8.2.0 declares
urllib3<2, which pins 1.26.20 and its open high severity advisories (fixed in
2.8.0), but never imports it. pip cannot be told to ignore that one cap, so the
library is replaced after ucc-gen has installed everything else. Drop this file
once splunktaucclib allows urllib3 2.
"""
import glob
import os
import shutil
import subprocess
import sys

URLLIB3 = "urllib3>=2.8.1,<3"


def replace_urllib3(lib):
    for old in glob.glob(os.path.join(lib, "urllib3")) + glob.glob(os.path.join(lib, "urllib3-*.dist-info")):
        shutil.rmtree(old)
    subprocess.run([sys.executable, "-m", "pip", "install", "--no-deps", "--no-compile", "--only-binary", ":all:",
                    "--target", lib, URLLIB3], check=True)
    found = [os.path.basename(p) for p in glob.glob(os.path.join(lib, "urllib3-*.dist-info"))]
    if len(found) != 1 or not found[0].startswith("urllib3-2."):
        raise SystemExit("additional_packaging: expected one urllib3 2.x in lib/, found %s" % found)
    print("additional_packaging: vendored %s" % found[0][: -len(".dist-info")])


def cleanup_output_files(output_directory, ta_name):
    replace_urllib3(os.path.join(output_directory, ta_name, "lib"))
