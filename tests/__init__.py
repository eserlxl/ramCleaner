# SPDX-License-Identifier: GPL-3.0-or-later
import os

# Since Python 3.14 argparse colors usage errors whenever stdout is a terminal, even when stderr is
# captured; makepkg runs check() on a terminal. Subprocesses inherit this too.
os.environ["PYTHON_COLORS"] = "0"
