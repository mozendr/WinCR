import pathlib
import subprocess
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
NTCR_EXE = REPO_ROOT / "target" / "release" / "ntcr.exe"


def main():
    proc = subprocess.run(
        [str(NTCR_EXE), "showcase", "--case", "nodejs-snapstart"],
        cwd=str(REPO_ROOT),
    )
    sys.exit(proc.returncode)


if __name__ == "__main__":
    main()
