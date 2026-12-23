"""Open this file in VS Code and press the Run button to run every test."""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
suite = unittest.defaultTestLoader.discover(str(HERE / "tests"), top_level_dir=str(HERE))
sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
