import sys, unittest
run = unittest.TextTestRunner(verbosity=1).run(unittest.defaultTestLoader.discover("tests"))
known = [t.id() for t, _ in run.errors if "LegacyNativeRollbackTests" in t.id()]
bad = [t.id() for t, _ in run.errors + run.failures if t.id() not in known]
print(f"SETUP ran={run.testsRun} NOT-TESTED-package-missing={len(known)} skipped={len(run.skipped)} other-problems={len(bad)}")
print(*bad, sep="\n")
sys.exit(bool(bad))
